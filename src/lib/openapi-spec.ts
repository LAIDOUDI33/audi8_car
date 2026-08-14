/**
 * OpenAPI 3.0 Specification Generator
 * SECURITI Enterprise Security Audit Platform
 * 
 * Generates comprehensive API documentation for all REST endpoints.
 * Supports JSON and YAML output formats.
 */

// ============================================================================
// TYPES
// ============================================================================

export interface OpenAPIParameter {
  name: string;
  in: 'path' | 'query' | 'header' | 'cookie';
  required?: boolean;
  description?: string;
  schema: Record<string, any>;
}

export interface OpenAPIRequestBody {
  description?: string;
  required?: boolean;
  content: {
    [contentType: string]: {
      schema: Record<string, any>;
      example?: any;
    };
  };
}

export interface OpenAPIResponse {
  description: string;
  content?: {
    [contentType: string]: {
      schema: Record<string, any>;
      example?: any;
    };
  };
}

export interface OpenAPIOperation {
  summary: string;
  description?: string;
  tags?: string[];
  parameters?: OpenAPIParameter[];
  requestBody?: OpenAPIRequestBody;
  responses: Record<string, OpenAPIResponse>;
  security?: Array<Record<string, string[]>>;
}

export interface OpenAPIPathItem {
  get?: OpenAPIOperation;
  post?: OpenAPIOperation;
  put?: OpenAPIOperation;
  patch?: OpenAPIOperation;
  delete?: OpenAPIOperation;
}

export interface OpenAPITag {
  name: string;
  description: string;
}

export interface OpenAPISpec {
  openapi: string;
  info: {
    title: string;
    description: string;
    version: string;
    contact?: {
      name: string;
      email: string;
      url?: string;
    };
    license?: {
      name: string;
      url: string;
    };
  };
  servers: Array<{
    url: string;
    description: string;
  }>;
  tags: OpenAPITag[];
  paths: Record<string, OpenAPIPathItem>;
  components: {
    securitySchemes: Record<string, any>;
    schemas: Record<string, any>;
    responses: Record<string, any>;
  };
}

// ============================================================================
// SCHEMA DEFINITIONS
// ============================================================================

const commonSchemas = {
  // Success response wrapper
  SuccessResponse: {
    type: 'object',
    properties: {
      success: { type: 'boolean', example: true },
      data: { type: 'object' },
      message: { type: 'string' },
    },
  },

  // Error response
  ErrorResponse: {
    type: 'object',
    properties: {
      success: { type: 'boolean', example: false },
      error: { type: 'string', example: 'Error message' },
    },
  },

  // Pagination
  Pagination: {
    type: 'object',
    properties: {
      total: { type: 'integer', example: 100 },
      limit: { type: 'integer', example: 20 },
      offset: { type: 'integer', example: 0 },
      hasMore: { type: 'boolean', example: true },
    },
  },

  // Scan object
  Scan: {
    type: 'object',
    properties: {
      id: { type: 'string', format: 'uuid' },
      name: { type: 'string', example: 'Weekly Network Scan' },
      scanType: { 
        type: 'string', 
        enum: ['COMPREHENSIVE', 'QUICK', 'VULNERABILITY', 'NETWORK', 'WEB'],
        example: 'COMPREHENSIVE'
      },
      status: { 
        type: 'string', 
        enum: ['QUEUED', 'RUNNING', 'PAUSED', 'COMPLETED', 'FAILED', 'CANCELLED'],
        example: 'COMPLETED'
      },
      progress: { type: 'number', minimum: 0, maximum: 100, example: 100 },
      totalVulns: { type: 'integer', example: 15 },
      config: { type: 'object' },
      startedAt: { type: 'string', format: 'date-time' },
      completedAt: { type: 'string', format: 'date-time' },
      createdAt: { type: 'string', format: 'date-time' },
      updatedAt: { type: 'string', format: 'date-time' },
      targets: {
        type: 'array',
        items: { $ref: '#/components/schemas/ScanTarget' }
      },
    },
  },

  ScanTarget: {
    type: 'object',
    properties: {
      id: { type: 'string' },
      targetValue: { type: 'string', example: '192.168.1.0/24' },
      targetType: { 
        type: 'string', 
        enum: ['IP', 'HOSTNAME', 'URL', 'CIDR_RANGE'],
        example: 'CIDR_RANGE'
      },
      status: { type: 'string', example: 'COMPLETED' },
    },
  },

  // Vulnerability object
  Vulnerability: {
    type: 'object',
    properties: {
      id: { type: 'string', format: 'uuid' },
      title: { type: 'string', example: 'SQL Injection in Login Form' },
      description: { type: 'string' },
      category: { 
        type: 'string', 
        enum: ['SQL_INJECTION', 'XSS', 'SSRF', 'CSRF', 'PATH_TRAVERSAL', 'CMD_INJECTION', 
                'XXE', 'OPEN_PORT', 'SERVICE_VULNERABILITY', 'DEFAULT_CREDENTIALS_SERVICE',
                'MISSING_SECURITY_HEADER', 'INFORMATION_DISCLOSURE', 'AUTH_BYPASS'],
        example: 'SQL_INJECTION'
      },
      severity: { 
        type: 'string', 
        enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'],
        example: 'HIGH'
      },
      cvssScore: { type: 'number', minimum: 0, maximum: 10, example: 8.5 },
      cvssVector: { type: 'string', example: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N' },
      cveId: { type: 'string', example: 'CVE-2024-12345' },
      cweId: { type: 'string', example: 'CWE-89' },
      owaspCategory: { type: 'string', example: 'A03:2021-Injection' },
      location: { type: 'string', example: '/api/login?username=admin' },
      payloadUsed: { type: 'string', example: "' OR 1=1--" },
      verificationStatus: { 
        type: 'string', 
        enum: ['UNVERIFIED', 'VERIFIED_TRUE_POSITIVE', 'VERIFIED_FALSE_POSITIVE', 'CONFIRMED'],
        example: 'VERIFIED_TRUE_POSITIVE'
      },
      confidence: { type: 'number', minimum: 0, maximum: 1, example: 0.95 },
      remediation: { type: 'string' },
      assetId: { type: 'string' },
      discoveredAt: { type: 'string', format: 'date-time' },
    },
  },

  // Asset object
  Asset: {
    type: 'object',
    properties: {
      id: { type: 'string', format: 'uuid' },
      ipAddress: { type: 'string', format: 'ipv4', example: '192.168.1.100' },
      hostname: { type: 'string', example: 'web-server-01' },
      macAddress: { type: 'string', example: '00:1A:2B:3C:4D:5E' },
      assetType: { 
        type: 'string', 
        enum: ['HOST', 'SERVER', 'WORKSTATION', 'ROUTER', 'FIREWALL', 'DEVICE', 'CONTAINER', 'CLOUD'],
        example: 'SERVER'
      },
      osGuess: { type: 'string', example: 'Ubuntu 22.04 LTS' },
      status: { 
        type: 'string', 
        enum: ['PENDING', 'SCANNING', 'SCANNED', 'ERROR', 'OFFLINE'],
        example: 'SCANNED'
      },
      lastScanned: { type: 'string', format: 'date-time' },
      createdAt: { type: 'string', format: 'date-time' },
      services: {
        type: 'array',
        items: { $ref: '#/components/schemas/Service' }
      },
    },
  },

  // Service object
  Service: {
    type: 'object',
    properties: {
      id: { type: 'string' },
      port: { type: 'integer', example: 443 },
      protocol: { type: 'string', enum: ['TCP', 'UDP'], example: 'TCP' },
      service: { type: 'string', example: 'https' },
      product: { type: 'string', example: 'nginx' },
      version: { type: 'string', example: '1.18.0' },
      state: { type: 'string', enum: ['OPEN', 'CLOSED', 'FILTERED'], example: 'OPEN' },
    },
  },

  // Tool object
  SecurityTool: {
    type: 'object',
    properties: {
      name: { type: 'string', example: 'sqli-scanner' },
      port: { type: 'integer', example: 3011 },
      category: { 
        type: 'string', 
        enum: ['reconnaissance', 'web', 'database', 'auth', 'attack', 'network', 'container', 'cloud', 'compliance'],
        example: 'web'
      },
      description: { type: 'string', example: 'SQL Injection Scanner' },
      status: { type: 'string', enum: ['online', 'offline', 'error'], example: 'online' },
      endpoints: {
        type: 'array',
        items: { type: 'string' }
      },
    },
  },

  // Report object
  Report: {
    type: 'object',
    properties: {
      id: { type: 'string', format: 'uuid' },
      scanId: { type: 'string' },
      title: { type: 'string', example: 'Security Audit Report - Weekly Network Scan' },
      format: { 
        type: 'string', 
        enum: ['MARKDOWN', 'PDF', 'HTML', 'JSON', 'CSV'],
        example: 'MARKDOWN'
      },
      executiveSummary: { type: 'string' },
      riskScore: { type: 'number', minimum: 0, maximum: 100, example: 72 },
      generatedAt: { type: 'string', format: 'date-time' },
      scan: { $ref: '#/components/schemas/Scan' },
    },
  },

  // Schedule object
  Schedule: {
    type: 'object',
    properties: {
      id: { type: 'string', format: 'uuid' },
      name: { type: 'string', example: 'Daily Vulnerability Scan' },
      description: { type: 'string' },
      target: { type: 'string', example: '192.168.1.0/24' },
      toolId: { type: 'string', example: 'vulnerability-scanner' },
      cronExpression: { type: 'string', example: '0 2 * * *' },
      scheduleType: { 
        type: 'string', 
        enum: ['DAILY', 'WEEKLY', 'MONTHLY', 'CUSTOM'],
        example: 'DAILY'
      },
      enabled: { type: 'boolean', example: true },
      lastRunAt: { type: 'string', format: 'date-time' },
      nextRunAt: { type: 'string', format: 'date-time' },
      config: { type: 'object' },
    },
  },

  // Tag object
  Tag: {
    type: 'object',
    properties: {
      id: { type: 'string', format: 'uuid' },
      name: { type: 'string', example: 'Production' },
      color: { type: 'string', example: '#EF4444' },
      description: { type: 'string', example: 'Production environment assets' },
      category: { type: 'string', example: 'Environment' },
      assetCount: { type: 'integer', example: 15 },
    },
  },

  // Health check response
  HealthCheck: {
    type: 'object',
    properties: {
      status: { type: 'string', enum: ['healthy', 'unhealthy'], example: 'healthy' },
      timestamp: { type: 'string', format: 'date-time' },
      version: { type: 'string', example: '1.0.0' },
      platform: { type: 'string', example: 'SECURITI Enterprise Security Audit Platform' },
      responseTime: { type: 'string', example: '45ms' },
      database: {
        type: 'object',
        properties: {
          status: { type: 'string', example: 'connected' },
          recordCount: { type: 'integer', example: 1500 },
        },
      },
      services: {
        type: 'object',
        properties: {
          checked: { type: 'integer' },
          online: { type: 'integer' },
          total: { type: 'integer' },
        },
      },
      system: {
        type: 'object',
        properties: {
          uptime: { type: 'string' },
          memory: { type: 'object' },
          nodeVersion: { type: 'string' },
        },
      },
    },
  },

  // Dashboard data
  DashboardData: {
    type: 'object',
    properties: {
      totalAssets: { type: 'integer' },
      totalVulnerabilities: { type: 'integer' },
      criticalCount: { type: 'integer' },
      highCount: { type: 'integer' },
      mediumCount: { type: 'integer' },
      lowCount: { type: 'integer' },
      totalScans: { type: 'integer' },
      activeScans: { type: 'integer' },
      completedScans: { type: 'integer' },
      riskScore: { type: 'number' },
      totalServices: { type: 'integer' },
      toolStatus: { type: 'object' },
      recentActivity: {
        type: 'array',
        items: { type: 'object' }
      },
      topAssets: {
        type: 'array',
        items: { type: 'object' }
      },
      complianceSummary: {
        type: 'object',
        properties: {
          owaspScore: { type: 'number' },
          pciDssScore: { type: 'number' },
          nistScore: { type: 'number' },
          overallScore: { type: 'number' },
        },
      },
    },
  },

  // Discovery result
  DiscoveryResult: {
    type: 'object',
    properties: {
      scanId: { type: 'string' },
      startTime: { type: 'string', format: 'date-time' },
      endTime: { type: 'string', format: 'date-time' },
      status: { type: 'string', enum: ['running', 'completed', 'error'] },
      targetNetwork: { type: 'string' },
      totalDevices: { type: 'integer' },
      onlineDevices: { type: 'integer' },
      devices: {
        type: 'array',
        items: {
          type: 'object',
          properties: {
            ip: { type: 'string' },
            hostname: { type: 'string' },
            macAddress: { type: 'string' },
            status: { type: 'string' },
            latency: { type: 'number' },
            ports: {
              type: 'array',
              items: { type: 'object' }
            },
            osGuess: { type: 'string' },
            services: { type: 'array', items: { type: 'string' } },
            type: { type: 'string' },
          },
        },
      },
      summary: {
        type: 'object',
        properties: {
          servers: { type: 'integer' },
          workstations: { type: 'integer' },
          routers: { type: 'integer' },
          mobileDevices: { type: 'integer' },
          iotDevices: { type: 'integer' },
          openPorts: { type: 'integer' },
          services: { type: 'object' },
        },
      },
    },
  },
};

// ============================================================================
// PATH DEFINITIONS
// ============================================================================

const apiPaths: Record<string, OpenAPIPathItem> = {
  // ==========================================================================
  // HEALTH CHECK ENDPOINT
  // ==========================================================================
  '/api/health': {
    get: {
      summary: 'Health Check',
      description: 'Returns the current health status of the platform including database connectivity, service status, and system metrics.',
      tags: ['System'],
      responses: {
        '200': {
          description: 'Platform is healthy',
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/HealthCheck' },
              example: {
                status: 'healthy',
                timestamp: '2024-01-15T10:30:00Z',
                version: '1.0.0',
                platform: 'SECURITI Enterprise Security Audit Platform',
                responseTime: '45ms',
                database: { status: 'connected', recordCount: 1500 },
                services: { checked: 33, online: 30, total: 33 },
              },
            },
          },
        },
        '503': {
          description: 'Service unavailable or unhealthy',
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/ErrorResponse' },
              example: { success: false, error: 'Database connection failed' },
            },
          },
        },
      },
    },
  },

  // ==========================================================================
  // DASHBOARD ENDPOINTS
  // ==========================================================================
  '/api/dashboard': {
    get: {
      summary: 'Get Dashboard Statistics',
      description: 'Returns aggregated dashboard data including vulnerability counts, scan statistics, risk scores, recent activity, and compliance metrics.',
      tags: ['Dashboard'],
      responses: {
        '200': {
          description: 'Dashboard data retrieved successfully',
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/DashboardData' },
              example: {
                success: true,
                data: {
                  totalAssets: 45,
                  totalVulnerabilities: 128,
                  criticalCount: 5,
                  highCount: 23,
                  mediumCount: 67,
                  lowCount: 33,
                  totalScans: 150,
                  activeScans: 2,
                  completedScans: 145,
                  riskScore: 68,
                  totalServices: 234,
                },
              },
            },
          },
        },
        '500': {
          description: 'Internal server error',
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/ErrorResponse' },
            },
          },
        },
      },
    },
  },

  // ==========================================================================
  // SCAN ENDPOINTS
  // ==========================================================================
  '/api/scans': {
    get: {
      summary: 'List All Scans',
      description: 'Retrieves a paginated list of security scans with optional filtering by status.',
      tags: ['Scans'],
      parameters: [
        {
          name: 'status',
          in: 'query',
          description: 'Filter scans by status',
          schema: {
            type: 'string',
            enum: ['QUEUED', 'RUNNING', 'PAUSED', 'COMPLETED', 'FAILED', 'CANCELLED'],
          },
        },
        {
          name: 'limit',
          in: 'query',
          description: 'Maximum number of results to return (default: 20)',
          schema: { type: 'integer', default: 20, maximum: 100 },
        },
        {
          name: 'offset',
          in: 'query',
          description: 'Number of results to skip (default: 0)',
          schema: { type: 'integer', default: 0 },
        },
      ],
      responses: {
        '200': {
          description: 'List of scans retrieved successfully',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  data: {
                    type: 'array',
                    items: { $ref: '#/components/schemas/Scan' },
                  },
                  pagination: { $ref: '#/components/schemas/Pagination' },
                },
              },
            },
          },
        },
        '500': {
          description: 'Internal server error',
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/ErrorResponse' },
            },
          },
        },
      },
    },
    post: {
      summary: 'Create New Scan',
      description: 'Creates a new security scan with specified targets and configuration.',
      tags: ['Scans'],
      requestBody: {
        description: 'Scan configuration',
        required: true,
        content: {
          'application/json': {
            schema: {
              type: 'object',
              required: ['name', 'targets'],
              properties: {
                name: { 
                  type: 'string', 
                  description: 'Display name for the scan',
                  example: 'Production Server Audit',
                },
                scanType: { 
                  type: 'string',
                  enum: ['COMPREHENSIVE', 'QUICK', 'VULNERABILITY', 'NETWORK', 'WEB'],
                  default: 'COMPREHENSIVE',
                },
                targets: {
                  type: 'array',
                  description: 'Array of target IPs, hostnames, URLs, or CIDR ranges',
                  items: { type: 'string' },
                  example: ['192.168.1.0/24', '10.0.0.1'],
                },
                config: {
                  type: 'object',
                  description: 'Additional scan configuration options',
                  example: { portRange: '1-1024', aggressive: false },
                },
              },
            },
            example: {
              name: 'Weekly Network Scan',
              scanType: 'COMPREHENSIVE',
              targets: ['192.168.1.0/24', 'web.example.com'],
              config: { timeout: 3600 },
            },
          },
        },
      },
      responses: {
        '201': {
          description: 'Scan created successfully',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  data: { $ref: '#/components/schemas/Scan' },
                  message: { type: 'string' },
                },
              },
            },
          },
        },
        '400': {
          description: 'Invalid request - missing required fields',
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/ErrorResponse' },
              example: { success: false, error: 'Name and targets array are required' },
            },
          },
        },
        '500': {
          description: 'Internal server error',
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/ErrorResponse' },
            },
          },
        },
      },
    },
  },

  '/api/scans/{id}': {
    get: {
      summary: 'Get Scan by ID',
      description: 'Retrieves detailed information about a specific scan including its targets and findings.',
      tags: ['Scans'],
      parameters: [
        {
          name: 'id',
          in: 'path',
          required: true,
          description: 'Unique identifier of the scan',
          schema: { type: 'string', format: 'uuid' },
        },
      ],
      responses: {
        '200': {
          description: 'Scan details retrieved successfully',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  data: { $ref: '#/components/schemas/Scan' },
                },
              },
            },
          },
        },
        '404': {
          description: 'Scan not found',
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/ErrorResponse' },
            },
          },
        },
      },
    },
    put: {
      summary: 'Update Scan',
      description: 'Updates an existing scan\'s configuration or status.',
      tags: ['Scans'],
      parameters: [
        {
          name: 'id',
          in: 'path',
          required: true,
          description: 'Unique identifier of the scan',
          schema: { type: 'string', format: 'uuid' },
        },
      ],
      requestBody: {
        description: 'Updated scan data',
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                name: { type: 'string' },
                status: { type: 'string', enum: ['PAUSED', 'CANCELLED'] },
                config: { type: 'object' },
              },
            },
          },
        },
      },
      responses: {
        '200': {
          description: 'Scan updated successfully',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  data: { $ref: '#/components/schemas/Scan' },
                },
              },
            },
          },
        },
        '404': {
          description: 'Scan not found',
        },
      },
    },
    delete: {
      summary: 'Delete Scan',
      description: 'Deletes a scan and its associated data.',
      tags: ['Scans'],
      parameters: [
        {
          name: 'id',
          in: 'path',
          required: true,
          description: 'Unique identifier of the scan',
          schema: { type: 'string', format: 'uuid' },
        },
      ],
      responses: {
        '200': {
          description: 'Scan deleted successfully',
          content: {
            'application/json': {
              schema: { type: 'object' },
              example: { success: true, message: 'Scan deleted' },
            },
          },
        },
        '404': {
          description: 'Scan not found',
        },
      },
    },
  },

  // ==========================================================================
  // VULNERABILITY ENDPOINTS
  // ==========================================================================
  '/api/vulnerabilities': {
    get: {
      summary: 'List All Vulnerabilities',
      description: 'Retrieves vulnerabilities with filtering, sorting, and pagination support.',
      tags: ['Vulnerabilities'],
      parameters: [
        {
          name: 'severity',
          in: 'query',
          description: 'Filter by severity level',
          schema: {
            type: 'string',
            enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'],
          },
        },
        {
          name: 'category',
          in: 'query',
          description: 'Filter by vulnerability category',
          schema: {
            type: 'string',
            enum: ['SQL_INJECTION', 'XSS', 'SSRF', 'CSRF', 'PATH_TRAVERSAL', 'CMD_INJECTION'],
          },
        },
        {
          name: 'verified',
          in: 'query',
          description: 'Filter by verification status (true/false)',
          schema: { type: 'boolean' },
        },
        {
          name: 'assetId',
          in: 'query',
          description: 'Filter by associated asset ID',
          schema: { type: 'string' },
        },
        {
          name: 'limit',
          in: 'query',
          schema: { type: 'integer', default: 20, maximum: 100 },
        },
        {
          name: 'offset',
          in: 'query',
          schema: { type: 'integer', default: 0 },
        },
      ],
      responses: {
        '200': {
          description: 'Vulnerabilities retrieved with summary statistics',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  data: {
                    type: 'array',
                    items: { $ref: '#/components/schemas/Vulnerability' },
                  },
                  summary: {
                    type: 'object',
                    properties: {
                      total: { type: 'integer' },
                      bySeverity: { type: 'object' },
                      byCategory: { type: 'object' },
                      byVerification: { type: 'object' },
                    },
                  },
                },
              },
            },
          },
        },
        '500': {
          description: 'Internal server error',
        },
      },
    },
    post: {
      summary: 'Create Vulnerability Record',
      description: 'Manually creates a new vulnerability record (typically used for manual findings).',
      tags: ['Vulnerabilities'],
      requestBody: {
        required: true,
        content: {
          'application/json': {
            schema: {
              type: 'object',
              required: ['title', 'category', 'assetId'],
              properties: {
                title: { type: 'string', example: 'Missing Authentication on Admin Panel' },
                description: { type: 'string' },
                category: { type: 'string', enum: ['SQL_INJECTION', 'XSS', 'SSRF', 'CSRF'] },
                severity: { type: 'string', default: 'MEDIUM', enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] },
                cvssScore: { type: 'number', minimum: 0, maximum: 10 },
                cvssVector: { type: 'string' },
                cveId: { type: 'string' },
                cweId: { type: 'string' },
                owaspCategory: { type: 'string' },
                location: { type: 'string' },
                payloadUsed: { type: 'string' },
                rawResponse: { type: 'string' },
                verificationStatus: { type: 'string', default: 'UNVERIFIED' },
                confidence: { type: 'number', default: 0.5 },
                falsePositive: { type: 'boolean', default: false },
                remediation: { type: 'string' },
                references: { type: 'array', items: { type: 'string' } },
                assetId: { type: 'string' },
                serviceId: { type: 'string' },
                discoveredBy: { type: 'string', default: 'manual' },
              },
            },
            example: {
              title: 'SQL Injection in Search Feature',
              category: 'SQL_INJECTION',
              severity: 'HIGH',
              cvssScore: 8.6,
              location: '/api/search?q=',
              assetId: 'asset-123',
            },
          },
        },
      },
      responses: {
        '201': {
          description: 'Vulnerability created successfully',
        },
        '400': {
          description: 'Missing required fields',
          content: {
            'application/json': {
              schema: { type: 'object' },
              example: { success: false, error: 'Missing required field: title' },
            },
          },
        },
        '500': {
          description: 'Internal server error',
        },
      },
    },
  },

  '/api/vulnerabilities/{id}': {
    get: {
      summary: 'Get Vulnerability by ID',
      description: 'Retrieves detailed information about a specific vulnerability.',
      tags: ['Vulnerabilities'],
      parameters: [
        {
          name: 'id',
          in: 'path',
          required: true,
          schema: { type: 'string', format: 'uuid' },
        },
      ],
      responses: {
        '200': {
          description: 'Vulnerability details',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  data: { $ref: '#/components/schemas/Vulnerability' },
                },
              },
            },
          },
        },
        '404': {
          description: 'Vulnerability not found',
        },
      },
    },
    put: {
      summary: 'Update Vulnerability',
      description: 'Updates vulnerability details such as status, notes, or remediation steps.',
      tags: ['Vulnerabilities'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      requestBody: {
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                verificationStatus: { type: 'string' },
                falsePositive: { type: 'boolean' },
                remediation: { type: 'string' },
                notes: { type: 'string' },
              },
            },
          },
        },
      },
      responses: {
        '200': { description: 'Vulnerability updated' },
        '404': { description: 'Not found' },
      },
    },
    delete: {
      summary: 'Delete Vulnerability',
      description: 'Removes a vulnerability record from the database.',
      tags: ['Vulnerabilities'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      responses: {
        '200': { description: 'Deleted successfully' },
        '404': { description: 'Not found' },
      },
    },
  },

  // ==========================================================================
  // ASSET ENDPOINTS
  // ==========================================================================
  '/api/assets': {
    get: {
      summary: 'List All Assets',
      description: 'Retrieves discovered assets with filtering and pagination.',
      tags: ['Assets'],
      parameters: [
        {
          name: 'type',
          in: 'query',
          description: 'Filter by asset type',
          schema: {
            type: 'string',
            enum: ['HOST', 'SERVER', 'WORKSTATION', 'ROUTER', 'FIREWALL', 'DEVICE', 'CONTAINER', 'CLOUD'],
          },
        },
        {
          name: 'status',
          in: 'query',
          schema: { type: 'string', enum: ['PENDING', 'SCANNING', 'SCANNED', 'ERROR', 'OFFLINE'] },
        },
        {
          name: 'hasVulns',
          in: 'query',
          description: 'Only return assets with vulnerabilities',
          schema: { type: 'boolean' },
        },
        {
          name: 'limit',
          in: 'query',
          schema: { type: 'integer', default: 20 },
        },
        {
          name: 'offset',
          in: 'query',
          schema: { type: 'integer', default: 0 },
        },
      ],
      responses: {
        '200': {
          description: 'Assets list with summary',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  data: {
                    type: 'array',
                    items: { $ref: '#/components/schemas/Asset' },
                  },
                  summary: {
                    type: 'object',
                    properties: {
                      totalAssets: { type: 'integer' },
                      byStatus: { type: 'object' },
                      byType: { type: 'object' },
                      totalServices: { type: 'integer' },
                      totalVulnerabilities: { type: 'integer' },
                    },
                  },
                },
              },
            },
          },
        },
        '500': { description: 'Server error' },
      },
    },
    post: {
      summary: 'Create Asset Record',
      description: 'Manually adds a new asset to track.',
      tags: ['Assets'],
      requestBody: {
        required: true,
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                ipAddress: { type: 'string', format: 'ipv4' },
                hostname: { type: 'string' },
                macAddress: { type: 'string' },
                assetType: { type: 'string', default: 'HOST' },
                osGuess: { type: 'string' },
                status: { type: 'string', default: 'PENDING' },
                tags: { type: 'array', items: { type: 'string' } },
              },
            },
            example: {
              ipAddress: '192.168.1.100',
              hostname: 'prod-web-01',
              assetType: 'SERVER',
              osGuess: 'Ubuntu 22.04 LTS',
            },
          },
        },
      },
      responses: {
        '201': { description: 'Asset created' },
        '400': { description: 'IP or hostname required' },
        '409': { description: 'Asset already exists' },
        '500': { description: 'Server error' },
      },
    },
  },

  '/api/assets/{id}': {
    get: {
      summary: 'Get Asset Details',
      description: 'Get comprehensive asset information including services and vulnerabilities.',
      tags: ['Assets'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      responses: {
        '200': { description: 'Asset details' },
        '404': { description: 'Asset not found' },
      },
    },
    put: {
      summary: 'Update Asset',
      description: 'Update asset properties.',
      tags: ['Assets'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      requestBody: {
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                hostname: { type: 'string' },
                osGuess: { type: 'string' },
                status: { type: 'string' },
                tags: { type: 'array', items: { type: 'string' } },
              },
            },
          },
        },
      },
      responses: {
        '200': { description: 'Asset updated' },
        '404': { description: 'Not found' },
      },
    },
    delete: {
      summary: 'Delete Asset',
      description: 'Remove an asset and its associated data.',
      tags: ['Assets'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      responses: {
        '200': { description: 'Asset deleted' },
        '404': { description: 'Not found' },
      },
    },
  },

  // ==========================================================================
  // TOOLS ENDPOINTS
  // ==========================================================================
  '/api/tools': {
    get: {
      summary: 'List Security Tools',
      description: 'Returns all available security scanning tools with their current status and categories.',
      tags: ['Tools'],
      responses: {
        '200': {
          description: 'Tools list with status',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  data: {
                    type: 'object',
                    properties: {
                      tools: {
                        type: 'array',
                        items: { $ref: '#/components/schemas/SecurityTool' },
                      },
                      toolsByCategory: { type: 'object' },
                      summary: {
                        type: 'object',
                        properties: {
                          totalTools: { type: 'integer' },
                          onlineTools: { type: 'integer' },
                          offlineTools: { type: 'integer' },
                          categories: { type: 'integer' },
                        },
                      },
                    },
                  },
                },
              },
              example: {
                success: true,
                data: {
                  tools: [
                    { name: 'sqli-scanner', port: 3011, category: 'web', status: 'online' },
                    { name: 'xss-scanner', port: 3010, category: 'web', status: 'online' },
                  ],
                  summary: { totalTools: 33, onlineTools: 30, offlineTools: 3, categories: 12 },
                },
              },
            },
          },
        },
        '500': { description: 'Server error' },
      },
    },
  },

  '/api/tools/{toolName}/execute': {
    post: {
      summary: 'Execute Security Tool',
      description: 'Runs a specific security scanning tool against provided targets.',
      tags: ['Tools'],
      parameters: [
        {
          name: 'toolName',
          in: 'path',
          required: true,
          description: 'Name of the tool to execute (e.g., sqli-scanner, xss-scanner)',
          schema: { type: 'string' },
        },
      ],
      requestBody: {
        required: true,
        content: {
          'application/json': {
            schema: {
              type: 'object',
              required: ['target'],
              properties: {
                target: { 
                  type: 'string', 
                  description: 'Target URL, IP, or hostname to scan',
                  example: 'http://example.com/login',
                },
                config: {
                  type: 'object',
                  description: 'Tool-specific configuration',
                  example: { method: 'GET', param: 'search' },
                },
                timeout: {
                  type: 'integer',
                  description: 'Timeout in seconds',
                  default: 300,
                },
              },
            },
            example: {
              target: 'http://example.com/search?q=test',
              config: { parameter: 'q', method: 'GET' },
              timeout: 120,
            },
          },
        },
      },
      responses: {
        '202': {
          description: 'Tool execution started',
          content: {
            'application/json': {
              schema: { type: 'object' },
              example: {
                success: true,
                jobId: 'job-abc123',
                message: 'Tool execution started',
                estimatedTime: '2-5 minutes',
              },
            },
          },
        },
        '400': {
          description: 'Invalid request or missing target',
        },
        '404': {
          description: 'Tool not found',
        },
        '503': {
          description: 'Tool service is offline',
        },
      },
    },
  },

  // ==========================================================================
  // REPORTS ENDPOINTS
  // ==========================================================================
  '/api/reports': {
    get: {
      summary: 'List Reports',
      description: 'Retrieves generated audit reports with pagination.',
      tags: ['Reports'],
      parameters: [
        { name: 'limit', in: 'query', schema: { type: 'integer', default: 20 } },
        { name: 'offset', in: 'query', schema: { type: 'integer', default: 0 } },
      ],
      responses: {
        '200': {
          description: 'Reports list',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  data: {
                    type: 'array',
                    items: { $ref: '#/components/schemas/Report' },
                  },
                  pagination: { $ref: '#/components/schemas/Pagination' },
                },
              },
            },
          },
        },
        '500': { description: 'Server error' },
      },
    },
    post: {
      summary: 'Generate Report',
      description: 'Generates a new security audit report for a completed scan.',
      tags: ['Reports'],
      requestBody: {
        required: true,
        content: {
          'application/json': {
            schema: {
              type: 'object',
              required: ['scanId'],
              properties: {
                scanId: { 
                  type: 'string', 
                  description: 'ID of the completed scan to generate report for',
                },
                format: {
                  type: 'string',
                  enum: ['MARKDOWN', 'PDF', 'HTML', 'JSON'],
                  default: 'MARKDOWN',
                },
              },
            },
            example: {
              scanId: 'scan-abc123',
              format: 'MARKDOWN',
            },
          },
        },
      },
      responses: {
        '201': {
          description: 'Report generated successfully',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  data: { $ref: '#/components/schemas/Report' },
                  message: { type: 'string' },
                },
              },
            },
          },
        },
        '400': { description: 'scanId required' },
        '404': { description: 'Scan not found' },
        '500': { description: 'Generation failed' },
      },
    },
  },

  '/api/reports/{id}': {
    get: {
      summary: 'Get Report',
      description: 'Retrieves a specific report by ID.',
      tags: ['Reports'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      responses: {
        '200': { description: 'Report details' },
        '404': { description: 'Report not found' },
      },
    },
    delete: {
      summary: 'Delete Report',
      description: 'Removes a report.',
      tags: ['Reports'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      responses: {
        '200': { description: 'Deleted' },
        '404': { description: 'Not found' },
      },
    },
  },

  '/api/reports/export': {
    get: {
      summary: 'Export Reports',
      description: 'Exports reports in various formats (CSV, JSON, PDF).',
      tags: ['Reports'],
      parameters: [
        {
          name: 'format',
          in: 'query',
          required: true,
          schema: { type: 'string', enum: ['csv', 'json', 'pdf', 'xlsx'] },
        },
        {
          name: 'scanId',
          in: 'query',
          description: 'Optional filter by scan ID',
          schema: { type: 'string' },
        },
        {
          name: 'dateFrom',
          in: 'query',
          schema: { type: 'string', format: 'date' },
        },
        {
          name: 'dateTo',
          in: 'query',
          schema: { type: 'string', format: 'date' },
        },
      ],
      responses: {
        '200': {
          description: 'Exported file',
          content: {
            'application/octet-stream': {
              schema: { type: 'string', format: 'binary' },
            },
            'application/json': {
              schema: { type: 'object' },
            },
            'text/csv': {
              schema: { type: 'string' },
            },
          },
        },
        '400': { description: 'Invalid format' },
        '500': { description: 'Export failed' },
      },
    },
  },

  '/api/reports/generate-pdf': {
    post: {
      summary: 'Generate PDF Report',
      description: 'Generates a professionally formatted PDF report for a scan.',
      tags: ['Reports'],
      requestBody: {
        content: {
          'application/json': {
            schema: {
              type: 'object',
              required: ['scanId'],
              properties: {
                scanId: { type: 'string' },
                includeExecutiveSummary: { type: 'boolean', default: true },
                includeFindings: { type: 'boolean', default: true },
                includeRemediation: { type: 'boolean', default: true },
                branding: {
                  type: 'object',
                  properties: {
                    companyName: { type: 'string' },
                    logoUrl: { type: 'string' },
                    primaryColor: { type: 'string' },
                  },
                },
              },
            },
          },
        },
      },
      responses: {
        '200': {
          description: 'PDF generated',
          content: {
            'application/pdf': {
              schema: { type: 'string', format: 'binary' },
            },
          },
        },
        '400': { description: 'Invalid request' },
        '404': { description: 'Scan not found' },
        '500': { description: 'PDF generation failed' },
      },
    },
  },

  // ==========================================================================
  // SCHEDULES ENDPOINTS
  // ==========================================================================
  '/api/schedules': {
    get: {
      summary: 'List Schedules',
      description: 'Retrieves all configured scan schedules.',
      tags: ['Schedules'],
      parameters: [
        {
          name: 'enabled',
          in: 'query',
          description: 'Filter by enabled status',
          schema: { type: 'boolean' },
        },
      ],
      responses: {
        '200': {
          description: 'Schedules list',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  schedules: {
                    type: 'array',
                    items: { $ref: '#/components/schemas/Schedule' },
                  },
                  count: { type: 'integer' },
                },
              },
            },
          },
        },
        '500': { description: 'Server error' },
      },
    },
    post: {
      summary: 'Create Schedule',
      description: 'Creates a new recurring scan schedule using cron expression.',
      tags: ['Schedules'],
      requestBody: {
        required: true,
        content: {
          'application/json': {
            schema: {
              type: 'object',
              required: ['name', 'target', 'toolId', 'cronExpression', 'scheduleType'],
              properties: {
                name: { type: 'string', example: 'Daily Production Scan' },
                description: { type: 'string' },
                target: { type: 'string', example: '192.168.1.0/24' },
                toolId: { type: 'string', example: 'vulnerability-scanner' },
                cronExpression: { type: 'string', example: '0 2 * * *' },
                scheduleType: { 
                  type: 'string', 
                  enum: ['DAILY', 'WEEKLY', 'MONTHLY', 'CUSTOM'],
                },
                enabled: { type: 'boolean', default: true },
                config: { type: 'object' },
              },
            },
            example: {
              name: 'Daily Full Scan',
              target: 'production-network',
              toolId: 'comprehensive-scanner',
              cronExpression: '0 3 * * *',
              scheduleType: 'DAILY',
              enabled: true,
            },
          },
        },
      },
      responses: {
        '201': { description: 'Schedule created' },
        '400': { description: 'Invalid input or cron expression' },
        '409': { description: 'Duplicate schedule' },
        '500': { description: 'Server error' },
      },
    },
  },

  '/api/schedules/{id}': {
    get: {
      summary: 'Get Schedule',
      tags: ['Schedules'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      responses: {
        '200': { description: 'Schedule details' },
        '404': { description: 'Not found' },
      },
    },
    put: {
      summary: 'Update Schedule',
      tags: ['Schedules'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      requestBody: {
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                name: { type: 'string' },
                enabled: { type: 'boolean' },
                cronExpression: { type: 'string' },
                config: { type: 'object' },
              },
            },
          },
        },
      },
      responses: {
        '200': { description: 'Updated' },
        '404': { description: 'Not found' },
      },
    },
    delete: {
      summary: 'Delete Schedule',
      tags: ['Schedules'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      responses: {
        '200': { description: 'Deleted' },
        '404': { description: 'Not found' },
      },
    },
  },

  // ==========================================================================
  // TAGS ENDPOINTS
  // ==========================================================================
  '/api/tags': {
    get: {
      summary: 'List Tags',
      description: 'Retrieves all available asset tags with usage counts.',
      tags: ['Tags'],
      responses: {
        '200': {
          description: 'Tags list',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  success: { type: 'boolean' },
                  tags: {
                    type: 'array',
                    items: { $ref: '#/components/schemas/Tag' },
                  },
                  count: { type: 'integer' },
                },
              },
              example: {
                success: true,
                tags: [
                  { id: '1', name: 'Production', color: '#EF4444', assetCount: 25 },
                  { id: '2', name: 'Critical', color: '#DC2626', assetCount: 10 },
                ],
                count: 15,
              },
            },
          },
        },
        '500': { description: 'Server error' },
      },
    },
    post: {
      summary: 'Create Tag',
      description: 'Creates a new tag for organizing assets.',
      tags: ['Tags'],
      requestBody: {
        required: true,
        content: {
          'application/json': {
            schema: {
              type: 'object',
              required: ['name'],
              properties: {
                name: { type: 'string', example: 'PCI-Scope' },
                color: { type: 'string', default: '#3B82F6', example: '#10B981' },
                description: { type: 'string', example: 'Assets in PCI scope' },
                category: { type: 'string', example: 'Compliance' },
              },
            },
          },
        },
      },
      responses: {
        '201': { description: 'Tag created' },
        '400': { description: 'Name required' },
        '409': { description: 'Tag already exists' },
        '500': { description: 'Server error' },
      },
    },
  },

  '/api/tags/{id}': {
    get: {
      summary: 'Get Tag',
      tags: ['Tags'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      responses: { '200': { description: 'Tag details' }, '404': { description: 'Not found' } },
    },
    put: {
      summary: 'Update Tag',
      tags: ['Tags'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      requestBody: {
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                name: { type: 'string' },
                color: { type: 'string' },
                description: { type: 'string' },
              },
            },
          },
        },
      },
      responses: { '200': { description: 'Updated' }, '404': { description: 'Not found' } },
    },
    delete: {
      summary: 'Delete Tag',
      tags: ['Tags'],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { type: 'string' } },
      ],
      responses: { '200': { description: 'Deleted' }, '404': { description: 'Not found' } },
    },
  },

  // ==========================================================================
  // EXPORT ENDPOINTS
  // ==========================================================================
  '/api/export/vulnerabilities': {
    get: {
      summary: 'Export Vulnerabilities',
      description: 'Exports vulnerability data in CSV or JSON format.',
      tags: ['Export'],
      parameters: [
        {
          name: 'format',
          in: 'query',
          required: true,
          schema: { type: 'string', enum: ['csv', 'json'] },
        },
        {
          name: 'severity',
          in: 'query',
          schema: { type: 'string' },
        },
        {
          name: 'verified',
          in: 'query',
          schema: { type: 'boolean' },
        },
      ],
      responses: {
        '200': {
          description: 'Exported data',
          content: {
            'text/csv': { schema: { type: 'string' } },
            'application/json': { schema: { type: 'object' } },
          },
        },
        '400': { description: 'Invalid format' },
      },
    },
  },

  '/api/export/assets': {
    get: {
      summary: 'Export Assets',
      description: 'Exports asset inventory data.',
      tags: ['Export'],
      parameters: [
        {
          name: 'format',
          in: 'query',
          required: true,
          schema: { type: 'string', enum: ['csv', 'json'] },
        },
        {
          name: 'type',
          in: 'query',
          schema: { type: 'string' },
        },
      ],
      responses: {
        '200': {
          description: 'Exported data',
          content: {
            'text/csv': { schema: { type: 'string' } },
            'application/json': { schema: { type: 'object' } },
          },
        },
      },
    },
  },

  '/api/export/scans': {
    get: {
      summary: 'Export Scans',
      description: 'Exports scan history data.',
      tags: ['Export'],
      parameters: [
        {
          name: 'format',
          in: 'query',
          required: true,
          schema: { type: 'string', enum: ['csv', 'json'] },
        },
        {
          name: 'status',
          in: 'query',
          schema: { type: 'string' },
        },
      ],
      responses: {
        '200': {
          description: 'Exported data',
          content: {
            'text/csv': { schema: { type: 'string' } },
            'application/json': { schema: { type: 'object' } },
          },
        },
      },
    },
  },

  '/api/export/full': {
    get: {
      summary: 'Full Data Export',
      description: 'Exports complete platform data including all entities and relationships.',
      tags: ['Export'],
      parameters: [
        {
          name: 'format',
          in: 'query',
          required: true,
          schema: { type: 'string', enum: ['json'] },
        },
      ],
      responses: {
        '200': {
          description: 'Complete export package',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  exportDate: { type: 'string', format: 'date-time' },
                  version: { type: 'string' },
                  assets: { type: 'array' },
                  vulnerabilities: { type: 'array' },
                  scans: { type: 'array' },
                  reports: { type: 'array' },
                },
              },
            },
          },
        },
        '500': { description: 'Export failed' },
      },
    },
  },

  // ==========================================================================
  // SERVICES ENDPOINTS
  // ==========================================================================
  '/api/services': {
    get: {
      summary: 'List Services Status',
      description: 'Returns status of all mini-security-scanner services with ability to start/stop them.',
      tags: ['Services'],
      parameters: [
        {
          name: 'name',
          in: 'query',
          description: 'Filter by specific service name',
          schema: { type: 'string' },
        },
        {
          name: 'category',
          in: 'query',
          description: 'Filter by service category',
          schema: {
            type: 'string',
            enum: ['reconnaissance', 'web', 'database', 'auth', 'attack', 'network', 'container', 'cloud', 'compliance'],
          },
        },
      ],
      responses: {
        '200': {
          description: 'Services status list',
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  services: {
                    type: 'array',
                    items: {
                      type: 'object',
                      properties: {
                        name: { type: 'string' },
                        port: { type: 'integer' },
                        category: { type: 'string' },
                        description: { type: 'string' },
                        status: { type: 'string', enum: ['running', 'stopped', 'error'] },
                        pid: { type: 'integer' },
                        startedAt: { type: 'string', format: 'date-time' },
                      },
                    },
                  },
                  summary: {
                    type: 'object',
                    properties: {
                      total: { type: 'integer' },
                      running: { type: 'integer' },
                      stopped: { type: 'integer' },
                      categories: { type: 'array', items: { type: 'string' } },
                    },
                  },
                },
              },
              example: {
                services: [
                  { name: 'port-scanner', port: 3008, category: 'reconnaissance', status: 'running' },
                  { name: 'sqli-scanner', port: 3011, category: 'web', status: 'stopped' },
                ],
                summary: { total: 33, running: 28, stopped: 5, categories: ['reconnaissance', 'web', 'database'] },
              },
            },
          },
        },
        '404': { description: 'Service not found (when filtered by name)' },
        '500': { description: 'Server error' },
      },
    },
    post: {
      summary: 'Manage Services',
      description: 'Start, stop, or restart security scanner services.',
      tags: ['Services'],
      requestBody: {
        required: true,
        content: {
          'application/json': {
            schema: {
              type: 'object',
              required: ['action'],
              properties: {
                action: {
                  type: 'string',
                  enum: ['start', 'stop', 'restart'],
                  description: 'Action to perform',
                },
                service: {
                  type: 'string',
                  description: 'Specific service name or "all" for bulk operation',
                  example: 'sqli-scanner',
                },
              },
            },
            example: { action: 'start', service: 'all' },
          },
        },
      },
      responses: {
        '200': {
          description: 'Action completed',
          content: {
            'application/json': {
              schema: { type: 'object' },
              example: {
                message: 'Start all services completed',
                results: [
                  { name: 'sqli-scanner', success: true, message: 'Starting on port 3011' },
                ],
                summary: { total: 33, succeeded: 30, failed: 3 },
              },
            },
          },
        },
        '400': { description: 'Invalid action' },
        '404': { description: 'Service not found' },
        '500': { description: 'Action failed' },
      },
    },
    delete: {
      summary: 'Clear Service Cache',
      description: 'Clears the in-memory service status cache.',
      tags: ['Services'],
      responses: {
        '200': {
          description: 'Cache cleared',
          content: {
            'application/json': {
              schema: { type: 'object' },
              example: { message: 'Service cache cleared' },
            },
          },
        },
      },
    },
  },

  // ==========================================================================
  // DISCOVERY ENDPOINTS
  // ==========================================================================
  '/api/discovery': {
    get: {
      summary: 'Discovery Operations',
      description: 'Get network info, scan results, or discovery history.',
      tags: ['Discovery'],
      parameters: [
        {
          name: 'action',
          in: 'query',
          description: 'Type of discovery operation',
          schema: {
            type: 'string',
            enum: ['network-info', 'result', 'history'],
          },
        },
        {
          name: 'scanId',
          in: 'query',
          description: 'Required when action=result',
          schema: { type: 'string' },
        },
      ],
      responses: {
        '200': {
          description: 'Discovery data',
          content: {
            'application/json': {
              schema: { type: 'object' },
              example: {
                'network-info': {
                  value: {
                    localIP: '192.168.1.100',
                    interfaces: [{ address: '192.168.1.100', netmask: '255.255.255.0' }],
                  },
                },
                'status': {
                  value: { activeScans: 1, completedScans: 5, message: 'Use POST to start a new discovery scan' },
                },
              },
            },
          },
        },
        '404': { description: 'Scan not found' },
        '500': { description: 'Discovery failed' },
      },
    },
    post: {
      summary: 'Start Discovery Scan',
      description: 'Initiates network discovery to find devices, services, and potential vulnerabilities.',
      tags: ['Discovery'],
      requestBody: {
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                type: {
                  type: 'string',
                  enum: ['quick', 'full'],
                  default: 'quick',
                  description: 'Scan depth - quick (common ports) or full (extensive)',
                },
                target: {
                  type: 'string',
                  description: 'Target network/IP/hostname (auto-detects if omitted)',
                  example: '192.168.1.0/24',
                },
                ports: {
                  type: 'array',
                  items: { type: 'integer' },
                  description: 'Custom ports to scan (overrides defaults)',
                },
              },
            },
            example: {
              type: 'quick',
              target: '192.168.1.0/24',
            },
          },
        },
      },
      responses: {
        '202': {
          description: 'Discovery scan initiated',
          content: {
            'application/json': {
              schema: { type: 'object' },
              example: {
                scanId: 'scan-1705312345678-abc123def',
                message: 'Discovery scan started',
                targetNetwork: '192.168.1.0/24',
                devicesToScan: 254,
                portsToCheck: 42,
                estimatedTime: '30-60 seconds',
              },
            },
          },
        },
        '500': { description: 'Failed to start scan' },
      },
    },
    delete: {
      summary: 'Cancel/Clear Discovery',
      description: 'Cancel an active scan or clear scan history.',
      tags: ['Discovery'],
      parameters: [
        {
          name: 'scanId',
          in: 'query',
          description: 'Optional: cancel specific scan, omit to clear all',
          schema: { type: 'string' },
        },
      ],
      responses: {
        '200': {
          description: 'Operation completed',
          content: {
            'application/json': {
              schema: { type: 'object' },
              example: { message: 'Scan cancelled', scanId: 'scan-abc123' },
            },
          },
        },
      },
    },
  },

  // ==========================================================================
  // API DOCS ENDPOINT
  // ==========================================================================
  '/api/docs': {
    get: {
      summary: 'OpenAPI Specification',
      description: 'Returns the complete OpenAPI 3.0 specification for this API in JSON or YAML format.',
      tags: ['System'],
      parameters: [
        {
          name: 'format',
          in: 'query',
          schema: { type: 'string', enum: ['json', 'yaml'], default: 'json' },
        },
      ],
      responses: {
        '200': {
          description: 'OpenAPI specification',
          content: {
            'application/json': { schema: { type: 'object' } },
            'application/x-yaml': { schema: { type: 'string' } },
          },
        },
      },
    },
  },
};

// ============================================================================
// TAG DEFINITIONS
// ============================================================================

const apiTags: OpenAPITag[] = [
  {
    name: 'System',
    description: 'System health, status, and API documentation endpoints',
  },
  {
    name: 'Dashboard',
    description: 'Dashboard statistics and overview data aggregation',
  },
  {
    name: 'Scans',
    description: 'Security scan management - create, monitor, and manage scans',
  },
  {
    name: 'Vulnerabilities',
    description: 'Vulnerability findings management and analysis',
  },
  {
    name: 'Assets',
    description: 'Discovered asset tracking and management',
  },
  {
    name: 'Tools',
    description: 'Security scanning tools registry and execution',
  },
  {
    name: 'Reports',
    description: 'Audit report generation and export functionality',
  },
  {
    name: 'Schedules',
    description: 'Automated scan scheduling and cron jobs',
  },
  {
    name: 'Tags',
    description: 'Asset tagging and categorization',
  },
  {
    name: 'Export',
    description: 'Data export endpoints for various formats',
  },
  {
    name: 'Services',
    description: 'Mini-service management and health monitoring',
  },
  {
    name: 'Discovery',
    description: 'Network discovery and infrastructure mapping',
  },
];

// ============================================================================
// MAIN SPEC GENERATOR
// ============================================================================

/**
 * Generate the complete OpenAPI 3.0 specification
 */
export function generateOpenAPISpec(): OpenAPISpec {
  return {
    openapi: '3.0.3',
    info: {
      title: 'SECURITI Enterprise Security Audit Platform API',
      description: `# Overview

The SECURITI API provides comprehensive access to all security auditing capabilities including:
- **Scan Management**: Create, configure, and monitor security scans
- **Vulnerability Tracking**: View, analyze, and manage discovered vulnerabilities  
- **Asset Management**: Track and organize discovered infrastructure assets
- **Tool Execution**: Run 33+ integrated security scanning tools
- **Reporting**: Generate professional audit reports in multiple formats
- **Discovery**: Automated network reconnaissance and mapping

# Authentication

Currently, the API uses session-based authentication. Include your session token in requests.

\`\`\`http
Authorization: Bearer <your-session-token>
\`\`\`

# Rate Limiting

API requests are rate-limited to ensure stability:
- Standard endpoints: 100 requests/minute
- Export/PDF generation: 10 requests/minute
- Tool execution: 20 requests/minute

# Errors

The API uses standard HTTP status codes:
- \`200\` - Success
- \`201\` - Resource created
- \`202\` - Accepted (async operation started)
- \`400\` - Bad request (validation error)
- \`401\` - Unauthorized
- \`404\` - Not found
- \`409\` - Conflict (duplicate resource)
- \`500\` - Internal server error
- \`503\` - Service unavailable`,
      version: '1.0.0',
      contact: {
        name: 'SECURITI Support',
        email: 'security@securiti-platform.com',
        url: 'https://docs.securiti-platform.com',
      },
      license: {
        name: 'Proprietary',
        url: 'https://securiti-platform.com/license',
      },
    },
    servers: [
      {
        url: '/api',
        description: 'Base API path',
      },
    ],
    tags: apiTags,
    paths: apiPaths,
    components: {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
          description: 'Session token authentication',
        },
      },
      schemas: commonSchemas,
      responses: {
        NotFound: {
          description: 'Resource not found',
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/ErrorResponse' },
              example: { success: false, error: 'Resource not found' },
            },
          },
        },
        ValidationError: {
          description: 'Validation error',
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/ErrorResponse' },
              example: { success: false, error: 'Invalid input data' },
            },
          },
        },
        ServerError: {
          description: 'Internal server error',
          content: {
            'application/json': {
              schema: { $ref: '#/components/schemas/ErrorResponse' },
              example: { success: false, error: 'Internal server error' },
            },
          },
        },
      },
    },
  };
}

/**
 * Convert OpenAPI spec to YAML format (simple implementation)
 */
export function specToYaml(spec: OpenAPISpec): string {
  const yamlStringify = (obj: any, indent = 0): string => {
    const spaces = '  '.repeat(indent);
    const lines: string[] = [];

    if (obj === null || obj === undefined) {
      return 'null';
    }

    if (typeof obj === 'string') {
      // Check if we need to quote the string
      if (obj.includes(':') || obj.includes('#') || obj.includes('\n') || obj.startsWith(' ') || obj === '') {
        return `"${obj.replace(/"/g, '\\"')}"`;
      }
      return obj;
    }

    if (typeof obj === 'number' || typeof obj === 'boolean') {
      return String(obj);
    }

    if (Array.isArray(obj)) {
      if (obj.length === 0) return '[]';
      for (const item of obj) {
        lines.push(`${spaces}- ${yamlStringify(item, indent + 1).trim()}`);
      }
      return lines.join('\n');
    }

    if (typeof obj === 'object') {
      const keys = Object.keys(obj);
      if (keys.length === 0) return '{}';
      for (const key of keys) {
        const value = obj[key];
        if (value === undefined) continue;

        if (Array.isArray(value) && value.length > 0 && typeof value[0] === 'object') {
          lines.push(`${spaces}${key}:`);
          lines.push(yamlStringify(value, indent + 1));
        } else if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
          lines.push(`${spaces}${key}:`);
          lines.push(yamlStringify(value, indent + 1));
        } else {
          lines.push(`${spaces}${key}: ${yamlStringify(value)}`);
        }
      }
      return lines.join('\n');
    }

    return String(obj);
  };

  return yamlStringify(spec);
}

/**
 * Get endpoint count statistics
 */
export function getEndpointStats(): {
  totalEndpoints: number;
  byMethod: Record<string, number>;
  byTag: Record<string, number>;
} {
  let totalEndpoints = 0;
  const byMethod: Record<string, number> = {};
  const byTag: Record<string, number> = {};

  for (const path of Object.values(apiPaths)) {
    for (const method of Object.keys(path)) {
      totalEndpoints++;
      byMethod[method.toUpperCase()] = (byMethod[method.toUpperCase()] || 0) + 1;

      const operation = path[method as keyof typeof path];
      if (operation?.tags) {
        for (const tag of operation.tags) {
          byTag[tag] = (byTag[tag] || 0) + 1;
        }
      }
    }
  }

  return { totalEndpoints, byMethod, byTag };
}
