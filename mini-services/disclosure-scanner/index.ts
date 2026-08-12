/**
 * Information Disclosure Scanner - Production Ready
 * Enterprise Security Audit Platform - Professional Security Tool
 * 
 * REAL Functionality:
 * - Makes actual HTTP requests to target URLs
 * - Analyzes response bodies for sensitive data patterns
 * - Checks HTTP headers for information disclosure
 * - Probes common sensitive file paths
 * - Detects source code exposure, debug info, credentials, etc.
 * 
 * @author Enterprise Security Audit Platform
 * @version 2.0.0 - Production Release
 * @port 3049
 */

import { serve } from "bun";

// ============================================================================
// Types & Interfaces
// ============================================================================

/** Risk levels for vulnerability classification */
type RiskLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

/** Category of disclosure finding */
type DisclosureCategory =
  | "source_code"
  | "debug_info"
  | "version_disclosure"
  | "credentials"
  | "sensitive_files"
  | "developer_comments"
  | "email_addresses"
  | "internal_ips"
  | "header_disclosure"
  | "api_endpoints"
  | "technology_fingerprint";

/** Pattern definition for content analysis */
interface DiscoveryPattern {
  pattern: RegExp;
  type: DisclosureCategory;
  severity: RiskLevel;
  description: string;
  evidenceLimit?: number;
}

/** Sensitive path definition */
interface SensitivePath {
  path: string;
  category: DisclosureCategory;
  description: string;
  riskLevel: RiskLevel;
  methods?: string[];
}

/** Disclosure finding from content analysis */
interface DisclosureFinding {
  type: DisclosureCategory;
  severity: RiskLevel;
  description: string;
  evidence: string[];
  location: 'body' | 'headers';
  url: string;
  timestamp: Date;
}

/** Header disclosure finding */
interface HeaderFinding {
  headerName: string;
  headerValue: string;
  severity: RiskLevel;
  description: string;
  url: string;
}

/** Path scan result */
interface PathScanResult {
  path: string;
  category: DisclosureCategory;
  description: string;
  found: boolean;
  statusCode: number;
  contentLength: number;
  responseTime: number;
  contentType: string;
  riskLevel: RiskLevel;
  evidence?: string;
  headers?: Record<string, string>;
}

/** Complete scan results */
interface ScanResults {
  targetUrl: string;
  scanId: string;
  startTime: Date;
  endTime: Date;
  totalDuration: number;
  
  // Content-based findings
  contentFindings: DisclosureFinding[];
  
  // Header findings
  headerFindings: HeaderFinding[];
  
  // Sensitive path findings
  pathFindings: PathScanResult[];
  
  // Summary statistics
  summary: {
    totalFindings: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
    infoCount: number;
    pathsChecked: number;
    pathsFound: number;
  };
  
  // Technology fingerprinting
  technologies: TechnologyDetection[];
}

/** Detected technology */
interface TechnologyDetection {
  name: string;
  category: string;
  confidence: 'high' | 'medium' | 'low';
  version?: string;
  evidence: string;
}

/** Scan configuration */
interface ScanConfig {
  targetUrl: string;
  checkContentPatterns?: boolean;
  checkHeaders?: boolean;
  probePaths?: boolean;
  maxConcurrency?: number;
  timeout?: number;
  followRedirects?: boolean;
  customPatterns?: DiscoveryPattern[];
  excludeCategories?: DisclosureCategory[];
}

// ============================================================================
// Constants & Configuration
// ============================================================================

const PORT = 3049;
const DEFAULT_TIMEOUT = 15000;
const MAX_CONCURRENT = 10;

/**
 * REAL Discovery Patterns - These detect actual sensitive data in HTTP responses
 * Each pattern is tested against response body content
 */
const DISCOVERY_PATTERNS: DiscoveryPattern[] = [
  // ==========================================================================
  // Source Code Exposure Patterns
  // ==========================================================================
  {
    pattern: /<\?php[\s\S]*?\?>/gi,
    type: "source_code",
    severity: "HIGH",
    description: "PHP source code exposed in response",
    evidenceLimit: 3
  },
  {
    pattern: /import\s+.*from\s+['"]\./gi,
    type: "source_code",
    severity: "MEDIUM",
    description: "JavaScript module paths visible in response"
  },
  {
    pattern: /require\s*\(\s*['"].*\.js['"]\s*\)/gi,
    type: "source_code",
    severity: "MEDIUM",
    description: "JavaScript require statements exposed"
  },
  {
    pattern: /namespace\s+[\w\\]+;/gi,
    type: "source_code",
    severity: "HIGH",
    description: "PHP namespace declaration visible"
  },
  {
    pattern: /(package|class|interface|enum)\s+\w+/gi,
    type: "source_code",
    severity: "MEDIUM",
    description: "Code structure keywords exposed"
  },
  {
    pattern: /<!--#include\s+(file|virtual)=/gi,
    type: "source_code",
    severity: "MEDIUM",
    description: "SSI (Server Side Include) directive visible"
  },

  // ==========================================================================
  // Debug Information Patterns
  // ==========================================================================
  {
    pattern: /(stack\s*trace|exception|fatal\s*error|warning:.*\.php)/gi,
    type: "debug_info",
    severity: "HIGH",
    description: "Debug error messages or stack traces in response"
  },
  {
    pattern: /at\s+.*\.\w+\(\w+\.js:\d+:\d+\)/gi,
    type: "debug_info",
    severity: "MEDIUM",
    description: "JavaScript stack trace visible"
  },
  {
    pattern: /(Notice|Warning|Error):\s*.*?(in|on)\s*line\s*\d+/gi,
    type: "debug_info",
    severity: "HIGH",
    description: "PHP error with line number exposed"
  },
  {
    pattern: /System\.NullReferenceException|System\.Exception/gi,
    type: "debug_info",
    severity: "HIGH",
    description: ".NET exception details exposed"
  },
  {
    pattern: /java\.lang\.(Exception|Error|NullPointerException)/gi,
    type: "debug_info",
    severity: "HIGH",
    description: "Java exception details exposed"
  },
  {
    pattern: /Traceback \(most recent call last\):/gi,
    type: "debug_info",
    severity: "HIGH",
    description: "Python traceback exposed"
  },
  {
    pattern: /<div[^>]*id="error"[^>]*>[\s\S]*?<\/div>/gi,
    type: "debug_info",
    severity: "MEDIUM",
    description: "Error div with potential debug info"
  },
  {
    pattern: /\[ERROR\]|\[WARN\]|\[DEBUG\]/gi,
    type: "debug_info",
    severity: "MEDIUM",
    description: "Log level markers in response"
  },

  // ==========================================================================
  // Version Disclosure Patterns
  // ==========================================================================
  {
    pattern: /(WordPress)\s*([\d.]+)/gi,
    type: "version_disclosure",
    severity: "MEDIUM",
    description: "WordPress version disclosed"
  },
  {
    pattern: /(Joomla!?)\s*([\d.]+)/gi,
    type: "version_disclosure",
    severity: "MEDIUM",
    description: "Joomla version disclosed"
  },
  {
    pattern: /(Drupal)\s*([\d.]+)/gi,
    type: "version_disclosure",
    severity: "MEDIUM",
    description: "Drupal version disclosed"
  },
  {
    pattern: /(Magento)\s*([\d.]+)/gi,
    type: "version_disclosure",
    severity: "MEDIUM",
    description: "Magento version disclosed"
  },
  {
    pattern: /(Laravel)\s*v?([\d.]+)/gi,
    type: "version_disclosure",
    severity: "MEDIUM",
    description: "Laravel framework version disclosed"
  },
  {
    pattern: /(Django)\s*([\d.]+)/gi,
    type: "version_disclosure",
    severity: "MEDIUM",
    description: "Django version disclosed"
  },
  {
    pattern: /(Express|ExpressJS)\s*([\d.]+)/gi,
    type: "version_disclosure",
    severity: "LOW",
    description: "Express.js version disclosed"
  },
  {
    pattern: /(Spring Boot|SpringFramework)\s*([\d.]+)/gi,
    type: "version_disclosure",
    severity: "MEDIUM",
    description: "Spring Boot version disclosed"
  },
  {
    pattern: /(Apache\/[\d.]+|nginx\/[\d.]+|IIS\/[\d.]+|lighttpd\/[\d.]+)/gi,
    type: "version_disclosure",
    severity: "LOW",
    description: "Web server version disclosed"
  },
  {
    pattern: /(PHP\/[\d.]+)/gi,
    type: "version_disclosure",
    severity: "LOW",
    description: "PHP version disclosed"
  },
  {
    pattern: /(OpenSSL\/[\d.]+)/gi,
    type: "version_disclosure",
    severity: "LOW",
    description: "OpenSSL version disclosed"
  },
  {
    pattern: /generator["\s:]+([^"<>\n]{0,100})/gi,
    type: "version_disclosure",
    severity: "LOW",
    description: "Meta generator tag with version info"
  },
  {
    pattern: /X-AspNet-Version[:\s]+([\d.]+)/gi,
    type: "version_disclosure",
    severity: "MEDIUM",
    description: "ASP.NET version in header"
  },
  {
    pattern: /X-Powered-By[:\s]+([^\r\n]+)/gi,
    type: "version_disclosure",
    severity: "LOW",
    description: "Technology info in X-Powered-By header"
  },

  // ==========================================================================
  // Credentials and Sensitive Data Patterns (CRITICAL)
  // ==========================================================================
  {
    pattern: /DB_HOST|DB_USER|DB_PASSWORD|database_password|db_pass/gi,
    type: "credentials",
    severity: "CRITICAL",
    description: "Database credentials configuration variable found"
  },
  {
    pattern: /(api[_\-]?key|secret[_\-]?key|access[_\-]?token|auth[_\-]?token)["'\s:=]+["']?[\w\-]{10,}/gi,
    type: "credentials",
    severity: "CRITICAL",
    description: "API key or secret token found in response"
  },
  {
    pattern: /-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----/gi,
    type: "credentials",
    severity: "CRITICAL",
    description: "Private key exposed in response!"
  },
  {
    pattern: /password\s*[:=]\s*["'][^"']+["']/gi,
    type: "credentials",
    severity: "CRITICAL",
    description: "Password assignment found in code/response"
  },
  {
    pattern: /(aws_access_key_id|aws_secret_access_key)[\s=]+["']?[A-Z0-9]{10,}/gi,
    type: "credentials",
    severity: "CRITICAL",
    description: "AWS credentials found!"
  },
  {
    pattern: /(AIza[A-Za-z0-9_-]{35})/g,
    type: "credentials",
    severity: "CRITICAL",
    description: "Google API key detected!"
  },
  {
    pattern: /(ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9_]{36,}/gi,
    type: "credentials",
    severity: "CRITICAL",
    description: "GitHub personal access token detected!"
  },
  {
    pattern: /(sk-[a-zA-Z0-9]{20,}T3BlbkFJ[a-zA-Z0-9]{20,}|sk-[a-zA-Z0-9]{48})/gi,
    type: "credentials",
    severity: "CRITICAL",
    description: "OpenAI API key detected!"
  },
  {
    pattern: /mongodb\+?:\/\/[^\s"'<>]+:[^\s"'<>]+@/gi,
    type: "credentials",
    severity: "CRITICAL",
    description: "MongoDB connection string with credentials!"
  },
  {
    pattern: /(mysql|postgres|postgresql):\/\/[^\s"'<>]+:[^\s"'<>]+@/gi,
    type: "credentials",
    severity: "CRITICAL",
    description: "Database connection string with credentials!"
  },
  {
    pattern: /jdbc:[^\s'"]+:[^\s'"]+@[^\s'"]+/gi,
    type: "credentials",
    severity: "CRITICAL",
    description: "JDBC connection string with potential credentials!"
  },
  {
    pattern: /(client_secret|client_id)[\s=]+["']?[\w\-\.]{10,}/gi,
    type: "credentials",
    severity: "CRITICAL",
    description: "OAuth client credentials found!"
  },

  // ==========================================================================
  // Developer Comments Patterns
  // ==========================================================================
  {
    pattern: /<!--[^>]*(TODO|FIXME|HACK|BUG|XXX|TEMP|TEMPORARY)[^>]*-->/gi,
    type: "developer_comments",
    severity: "LOW",
    description: "Developer TODO/FIXME comment in HTML"
  },
  {
    pattern: /\/\*[^*]*(TODO|FIXME|HACK|XXX)[^*]*\*\//gi,
    type: "developer_comments",
    severity: "LOW",
    description: "Developer comment in CSS/JS"
  },
  {
    pattern: /\/\/.*(TODO|FIXME|HACK|BUG|XXX)/gi,
    type: "developer_comments",
    severity: "LOW",
    description: "Single-line developer comment"
  },
  {
    pattern: /#.*(TODO|FIXME|HACK|XXX)/gi,
    type: "developer_comments",
    severity: "LOW",
    description: "Shell/Python style developer comment"
  },

  // ==========================================================================
  // Email Address Patterns
  // ==========================================================================
  {
    pattern: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
    type: "email_addresses",
    severity: "INFO",
    description: "Email address found in response"
  },

  // ==========================================================================
  // Internal IP Address Patterns
  // ==========================================================================
  {
    pattern: /\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
    type: "internal_ips",
    severity: "MEDIUM",
    description: "Internal/private IP address leaked"
  },

  // ==========================================================================
  // Sensitive File Content Patterns
  // ==========================================================================
  {
    pattern: /\[core\][\s\S]*?site_url/gi,
    type: "sensitive_files",
    severity: "HIGH",
    description: "WordPress wp-config.php content exposed!"
  },
  {
    pattern: /\$wp_version\s*=\s*['"][^'"]+['"]/gi,
    type: "sensitive_files",
    severity: "MEDIUM",
    description: "WordPress version variable exposed"
  },
  {
    pattern: /(APP_KEY|APP_SECRET|ENCRYPTION_KEY)=/gi,
    type: "sensitive_files",
    severity: "CRITICAL",
    description: "Application encryption key configuration!"
  },
  {
    pattern: /SECRET_KEY_BASE|RAILS_MASTER_KEY/gi,
    type: "sensitive_files",
    severity: "CRITICAL",
    description: "Rails secret key base exposed!"
  }
];

/**
 * Header patterns that indicate information disclosure
 */
const HEADER_DISCLOSURE_PATTERNS: { pattern: RegExp; name: string; severity: RiskLevel; description: string }[] = [
  { pattern: /^x-powered-by$/i, name: 'X-Powered-By', severity: 'LOW', description: 'Reveals server technology' },
  { pattern: /^x-aspnet-version$/i, name: 'X-AspNet-Version', severity: 'MEDIUM', description: 'Reveals ASP.NET version' },
  { pattern: /^x-runtime$/i, name: 'X-Runtime', severity: 'LOW', description: 'Reveals processing time' },
  { pattern: /^x-debug$/i, name: 'X-Debug', severity: 'HIGH', description: 'Debug mode enabled!' },
  { pattern: /^server$/i, name: 'Server', severity: 'LOW', description: 'May reveal server software/version' },
  { pattern: /^x-generator$/i, name: 'X-Generator', severity: 'LOW', description: 'Reveals CMS/framework' },
  { pattern: /^via$/i, name: 'Via', severity: 'INFO', description: 'Proxy/intermediary info' },
  { pattern: /^x-forwarded/i, name: 'X-Forwarded-*', severity: 'INFO', description: 'Original request info leaked' },
  { pattern: /^set-cookie$/i, name: 'Set-Cookie', severity: 'LOW', description: 'Cookie settings may reveal info' },
  { pattern: /^www-authenticate$/i, name: 'WWW-Authenticate', severity: 'MEDIUM', description: 'Auth mechanism revealed' },
];

/**
 * Sensitive paths to probe - These are common paths that expose sensitive data
 */
const SENSITIVE_PATHS: SensitivePath[] = [
  // Version Control Exposure
  { path: "/.git/config", category: "sensitive_files", description: "Git config exposure", riskLevel: "CRITICAL" },
  { path: "/.git/HEAD", category: "sensitive_files", description: "Git HEAD reference", riskLevel: "HIGH" },
  { path: "/.svn/entries", category: "sensitive_files", description: "SVN entries", riskLevel: "HIGH" },
  { path: "/.hg/store", category: "sensitive_files", description: "Mercurial store", riskLevel: "HIGH" },
  { path: "/.bzr", category: "sensitive_files", description: "Bazaar directory", riskLevel: "MEDIUM" },
  
  // Environment & Configuration Files
  { path: "/.env", category: "sensitive_files", description: "Environment variables file!", riskLevel: "CRITICAL" },
  { path: "/.env.local", category: "sensitive_files", description: "Local environment file", riskLevel: "CRITICAL" },
  { path: "/.env.production", category: "sensitive_files", description: "Production env file!", riskLevel: "CRITICAL" },
  { path: "/.env.development", category: "sensitive_files", description: "Development env file", riskLevel: "HIGH" },
  { path: "/.env.backup", category: "sensitive_files", description: "Backup env file!", riskLevel: "CRITICAL" },
  { path: "/.env.bak", category: "sensitive_files", description: "Bak env file!", riskLevel: "CRITICAL" },
  { path: "/.env.old", category: "sensitive_files", description: "Old env file", riskLevel: "HIGH" },
  { path: "/.htaccess", category: "sensitive_files", description: "Apache config", riskLevel: "MEDIUM" },
  { path: "/.htpasswd", category: "sensitive_files", description: "Apache password file!", riskLevel: "CRITICAL" },
  { path: "/config.php", category: "sensitive_files", description: "PHP config file", riskLevel: "HIGH" },
  { path: "/configuration.php", category: "sensitive_files", description: "Joomla config", riskLevel: "CRITICAL" },
  { path: "/wp-config.php", category: "sensitive_files", description: "WordPress config!", riskLevel: "CRITICAL" },
  { path: "/wp-config.php.bak", category: "sensitive_files", description: "WordPress config backup!", riskLevel: "CRITICAL" },
  { path: "/wp-config.php~", category: "sensitive_files", description: "WordPress config temp!", riskLevel: "CRITICAL" },
  { path: "/web.config", category: "sensitive_files", description: "IIS/ASP.NET config", riskLevel: "HIGH" },
  { path: "/settings.py", category: "sensitive_files", description: "Python Django settings", riskLevel: "HIGH" },
  { path: "/application.yml", category: "sensitive_files", description: "Spring config", riskLevel: "HIGH" },
  { path: "/application.properties", category: "sensitive_files", description: "Java properties", riskLevel: "HIGH" },
  { path: "/database.yml", category: "sensitive_files", description: "Rails database config!", riskLevel: "CRITICAL" },
  { path: "/local.xml", category: "sensitive_files", description: "Magento local config", riskLevel: "CRITICAL" },
  
  // Backup Files
  { path: "/backup.sql", category: "sensitive_files", description: "SQL backup file!", riskLevel: "CRITICAL" },
  { path: "/db.sql", category: "sensitive_files", description: "Database dump!", riskLevel: "CRITICAL" },
  { path: "/dump.sql", category: "sensitive_files", description: "Database dump!", riskLevel: "CRITICAL" },
  { path: "/backup.zip", category: "sensitive_files", description: "Backup archive", riskLevel: "HIGH" },
  { path: "/backup.tar.gz", category: "sensitive_files", description: "Compressed backup", riskLevel: "HIGH" },
  { path: "/wwwroot.zip", category: "sensitive_files", description: "Website archive!", riskLevel: "CRITICAL" },
  { path: "/www.zip", category: "sensitive_files", description: "Website zip!", riskLevel: "CRITICAL" },
  { path: "/archive.tar.bz2", category: "sensitive_files", description: "Archive file", riskLevel: "HIGH" },
  { path: "/1.zip", category: "sensitive_files", description: "Numeric backup", riskLevel: "MEDIUM" },
  
  // IDE/Editor Files
  { path: "/.DS_Store", category: "sensitive_files", description: "macOS DS_Store", riskLevel: "LOW" },
  { path: "/.idea/", category: "sensitive_files", description: "JetBrains IDE config", riskLevel: "MEDIUM" },
  { path: "/.vscode/", category: "sensitive_files", description: "VS Code config", riskLevel: "LOW" },
  { path: "/.project", category: "sensitive_files", description: "Eclipse project", riskLevel: "LOW" },
  { path: "/.vs/", category: "sensitive_files", description: "Visual Studio config", riskLevel: "MEDIUM" },
  { path: "/Thumbs.db", category: "sensitive_files", description: "Windows thumbnail cache", riskLevel: "LOW" },
  { path: "/desktop.ini", category: "sensitive_files", description: "Windows desktop ini", riskLevel: "LOW" },
  
  // Log Files
  { path: "/error.log", category: "sensitive_files", description: "Error log file", riskLevel: "MEDIUM" },
  { path: "/access.log", category: "sensitive_files", description: "Access log file", riskLevel: "MEDIUM" },
  { path: "/apache/logs/error.log", category: "sensitive_files", description: "Apache error log", riskLevel: "MEDIUM" },
  { path: "/logs/error.log", category: "sensitive_files", description: "Application error log", riskLevel: "MEDIUM" },
  { path: "/var/log/apache2/error.log", category: "sensitive_files", description: "Linux Apache log", riskLevel: "MEDIUM" },
  { path: "/php_errors.log", category: "sensitive_files", description: "PHP errors log!", riskLevel: "HIGH" },
  { path: "/debug.log", category: "sensitive_files", description: "Debug log file", riskLevel: "HIGH" },
  
  // API Documentation Endpoints
  { path: "/swagger.json", category: "api_endpoints", description: "Swagger API spec", riskLevel: "LOW" },
  { path: "/swagger-ui.html", category: "api_endpoints", description: "Swagger UI", riskLevel: "LOW" },
  { path: "/api-docs", category: "api_endpoints", description: "API docs endpoint", riskLevel: "LOW" },
  { path: "/openapi.json", category: "api_endpoints", description: "OpenAPI spec", riskLevel: "LOW" },
  { path: "/graphql", category: "api_endpoints", description: "GraphQL endpoint", riskLevel: "LOW" },
  { path: "/graphiql", category: "api_endpoints", description: "GraphiQL IDE", riskLevel: "MEDIUM" },
  { path: "/redoc", category: "api_endpoints", description: "ReDoc viewer", riskLevel: "LOW" },
  { path: "/api/swagger.yaml", category: "api_endpoints", description: "Swagger YAML", riskLevel: "LOW" },
  { path: "/v1/api-docs", category: "api_endpoints", description: "v1 API docs", riskLevel: "LOW" },
  { path: "/v2/api-docs", category: "api_endpoints", description: "v2 API docs", riskLevel: "LOW" },
  { path: "/v3/api-docs", category: "api_endpoints", description: "v3 API docs", riskLevel: "LOW" },
  
  // Debug/Development Endpoints
  { path: "/debug", category: "sensitive_files", description: "Debug endpoint", riskLevel: "HIGH" },
  { path: "/debug/pprof/", category: "sensitive_files", description: "Go pprof profiler", riskLevel: "HIGH" },
  { path: "/actuator", category: "sensitive_files", description: "Spring Actuator", riskLevel: "HIGH" },
  { path: "/actuator/env", category: "sensitive_files", description: "Actuator ENV!", riskLevel: "CRITICAL" },
  { path: "/actuator/heapdump", category: "sensitive_files", description: "Heap dump!", riskLevel: "CRITICAL" },
  { path: "/actuator/configprops", category: "sensitive_files", description: "Config props!", riskLevel: "CRITICAL" },
  { path: "/console", category: "sensitive_files", description: "Console endpoint!", riskLevel: "CRITICAL" },
  { path: "/phpinfo.php", category: "sensitive_files", description: "PHP info page", riskLevel: "HIGH" },
  { path: "/server-status", category: "sensitive_files", description: "Apache status", riskLevel: "MEDIUM" },
  { path: "/elmah.axd", category: "sensitive_files", description: "ELMAH error handler", riskLevel: "HIGH" },
  { path: "/trace.axd", category: "sensitive_files", description: "ASP.NET trace", riskLevel: "HIGH" },
  { path: "/_profiler/phpinfo", category: "sensitive_files", description: "Symfony profiler", riskLevel: "HIGH" },
  { path: "/WEB-INF/web.xml", category: "sensitive_files", description: "Java WEB-INF", riskLevel: "HIGH" },
  
  // Well-Known & Common Files
  { path: "/robots.txt", category: "sensitive_files", description: "Robots.txt (may reveal paths)", riskLevel: "LOW" },
  { path: "/sitemap.xml", category: "sensitive_files", description: "Sitemap XML", riskLevel: "LOW" },
  { path: "/crossdomain.xml", category: "sensitive_files", description: "Flash cross-domain policy", riskLevel: "MEDIUM" },
  { path: "/.well-known/security.txt", category: "sensitive_files", description: "Security contact", riskLevel: "INFO" },
  { path: "/composer.json", category: "sensitive_files", description: "Composer dependencies", riskLevel: "MEDIUM" },
  { path: "/package.json", category: "sensitive_files", description: "NPM package info", riskLevel: "MEDIUM" },
  { path: "/Gemfile", category: "sensitive_files", description: "Ruby dependencies", riskLevel: "MEDIUM" },
  { path: "/requirements.txt", category: "sensitive_files", description: "Python dependencies", riskLevel: "MEDIUM" },
  { path: "/README.md", category: "sensitive_files", description: "README file", riskLevel: "INFO" },
  { path: "/LICENSE", category: "sensitive_files", description: "License file", riskLevel: "INFO" },
  
  // Source Code Directories
  { path: "/src/", category: "sensitive_files", description: "Source code dir", riskLevel: "HIGH" },
  { path: "/.gitignore", category: "sensitive_files", description: "Git ignore rules", riskLevel: "LOW" },
  { path: "/.dockerignore", category: "sensitive_files", description: "Docker ignore", riskLevel: "INFO" },
  { path: "/Dockerfile", category: "sensitive_files", description: "Docker build file", riskLevel: "MEDIUM" },
  { path: "/docker-compose.yml", category: "sensitive_files", description: "Docker compose", riskLevel: "MEDIUM" },
];

// ============================================================================
// Utility Functions
// ============================================================================

function getTimestamp(): string {
  return new Date().toISOString();
}

function generateScanId(): string {
  return `scan-${Date.now()}-${Math.random().toString(36).substring(2, 8)}`;
}

function truncate(str: string, maxLength: number = 200): string {
  if (!str) return "";
  return str.length > maxLength ? str.substring(0, maxLength) + "..." : str;
}

function isFoundStatus(statusCode: number): boolean {
  return statusCode >= 200 && statusCode < 400 && statusCode !== 204 && statusCode !== 304;
}

function getRiskOrder(level: RiskLevel): number {
  const order: Record<RiskLevel, number> = {
    CRITICAL: 5,
    HIGH: 4,
    MEDIUM: 3,
    LOW: 2,
    INFO: 1,
  };
  return order[level] || 0;
}

// ============================================================================
// Real HTTP Request Functions
// ============================================================================

/**
 * Makes a REAL HTTP request to the target URL
 * Returns detailed response including status, headers, body, timing
 */
async function makeRequest(
  url: string,
  method: string = "GET",
  timeout: number = DEFAULT_TIMEOUT,
  followRedirects: boolean = false
): Promise<{
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  time: number;
  contentLength: number;
}> {
  const startTime = Date.now();
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);

  try {
    const response = await fetch(url, {
      method,
      signal: controller.signal,
      redirect: followRedirects ? "follow" : "manual",
      headers: {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Cache-Control": "no-cache",
      },
    });

    const elapsed = Date.now() - startTime;
    const body = await response.text();

    const headers: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      headers[key] = value;
    });

    const headerLength = parseInt(headers["content-length"] || "0", 10);
    const contentLength = headerLength > 0 ? headerLength : body.length;

    return {
      status: response.status,
      statusText: response.statusText,
      headers,
      body,
      time: elapsed,
      contentLength,
    };
  } catch (error: unknown) {
    const elapsed = Date.now() - startTime;
    const err = error as Error;
    if (err.name === 'AbortError') {
      throw new Error(`Request timeout after ${timeout}ms`);
    }
    throw err;
  } finally {
    clearTimeout(timeoutId);
  }
}

// ============================================================================
// Content Analysis Functions (REAL Pattern Matching)
// ============================================================================

/**
 * Analyzes response body for sensitive data using REAL regex patterns
 * This is the core of the disclosure scanner - it finds actual leaks
 */
function analyzeResponseBody(body: string, url: string, customPatterns?: DiscoveryPattern[]): DisclosureFinding[] {
  const findings: DisclosureFinding[] = [];
  const allPatterns = customPatterns ? [...DISCOVERY_PATTERNS, ...customPatterns] : DISCOVERY_PATTERNS;

  for (const pattern of allPatterns) {
    try {
      // Reset regex state for global patterns
      const regex = new RegExp(pattern.pattern.source, pattern.pattern.flags);
      const matches = body.match(regex);

      if (matches && matches.length > 0) {
        const limit = pattern.evidenceLimit || 5;
        findings.push({
          type: pattern.type,
          severity: pattern.severity,
          description: pattern.description,
          evidence: matches.slice(0, limit).map(m => truncate(m.trim(), 200)),
          location: 'body',
          url: url,
          timestamp: new Date(),
        });
      }
    } catch (e) {
      // Skip invalid patterns
      console.error(`Pattern error: ${e}`);
    }
  }

  return findings;
}

/**
 * Analyzes HTTP headers for information disclosure
 */
function analyzeHeaders(headers: Record<string, string>, url: string): HeaderFinding[] {
  const findings: HeaderFinding[] = [];

  for (const [headerName, headerValue] of Object.entries(headers)) {
    for (const pattern of HEADER_DISCLOSURE_PATTERNS) {
      if (pattern.pattern.test(headerName)) {
        findings.push({
          headerName: pattern.name,
          headerValue: truncate(headerValue, 100),
          severity: pattern.severity,
          description: pattern.description,
          url: url,
        });
        break;
      }
    }
  }

  return findings;
}

/**
 * Detect technologies from response content and headers
 */
function detectTechnologies(
  body: string,
  headers: Record<string, string>,
  statusCode: number
): TechnologyDetection[] {
  const techs: TechnologyDetection[] = [];

  // Server header detection
  const serverHeader = headers['server'] || '';
  if (serverHeader) {
    if (/apache/i.test(serverHeader)) {
      techs.push({ name: 'Apache', category: 'Web Server', confidence: 'high', version: serverHeader.replace(/apache\//i, ''), evidence: `Server: ${serverHeader}` });
    } else if (/nginx/i.test(serverHeader)) {
      techs.push({ name: 'Nginx', category: 'Web Server', confidence: 'high', version: serverHeader.replace(/nginx\//i, ''), evidence: `Server: ${serverHeader}` });
    } else if (/iis/i.test(serverHeader)) {
      techs.push({ name: 'IIS', category: 'Web Server', confidence: 'high', version: serverHeader.replace(/Microsoft-IIS\//i, ''), evidence: `Server: ${serverHeader}` });
    }
  }

  // X-Powered-By detection
  const poweredBy = headers['x-powered-by'] || '';
  if (poweredBy) {
    if (/php/i.test(poweredBy)) {
      techs.push({ name: 'PHP', category: 'Programming Language', confidence: 'high', evidence: `X-Powered-By: ${poweredBy}` });
    } else if (/asp\.net/i.test(poweredBy)) {
      techs.push({ name: 'ASP.NET', category: 'Framework', confidence: 'high', evidence: `X-Powered-By: ${poweredBy}` });
    } else if (/express/i.test(poweredBy)) {
      techs.push({ name: 'Express.js', category: 'Framework', confidence: 'high', evidence: `X-Powered-By: ${poweredBy}` });
    }
  }

  // Content-based CMS detection
  if (/wp-content|wordpress|wp-includes/i.test(body)) {
    techs.push({ name: 'WordPress', category: 'CMS', confidence: 'high', evidence: 'WordPress-specific paths/content found' });
  }
  if (/joomla/i.test(body)) {
    techs.push({ name: 'Joomla', category: 'CMS', confidence: 'medium', evidence: 'Joomla indicators found' });
  }
  if (/drupal/i.test(body)) {
    techs.push({ name: 'Drupal', category: 'CMS', confidence: 'medium', evidence: 'Drupal indicators found' });
  }
  if (/laravel/i.test(body)) {
    techs.push({ name: 'Laravel', category: 'Framework', confidence: 'medium', evidence: 'Laravel indicators found' });
  }
  if (/django/i.test(body) || /csrfmiddlewaretoken/i.test(body)) {
    techs.push({ name: 'Django', category: 'Framework', confidence: 'medium', evidence: 'Django CSRF token found' });
  }
  if (/spring|springframework/i.test(body)) {
    techs.push({ name: 'Spring', category: 'Framework', confidence: 'medium', evidence: 'Spring Framework indicators found' });
  }
  if (/next\.js|__next_data__/i.test(body)) {
    techs.push({ name: 'Next.js', category: 'Framework', confidence: 'high', evidence: '__NEXT_DATA__ found' });
  }
  if (/react/i.test(body) && /__INITIAL_STATE__|_NEXT_DATA__/i.test(body)) {
    techs.push({ name: 'React', category: 'Library', confidence: 'medium', evidence: 'React hydration markers found' });
  }
  if (/vue/i.test(body) || /__vue__/i.test(body)) {
    techs.push({ name: 'Vue.js', category: 'Framework', confidence: 'medium', evidence: 'Vue.js markers found' });
  }
  if (/angular/i.test(body) || /ng-version/i.test(body)) {
    techs.push({ name: 'Angular', category: 'Framework', confidence: 'medium', evidence: 'Angular markers found' });
  }

  // Set-Cookie analysis
  const setCookie = headers['set-cookie'] || '';
  if (setCookie) {
    if (/PHPSESSID/i.test(setCookie)) {
      techs.push({ name: 'PHP', category: 'Programming Language', confidence: 'high', evidence: 'PHP session cookie found' });
    }
    if (/JSESSIONID/i.test(setCookie)) {
      techs.push({ name: 'Java/JSP', category: 'Technology', confidence: 'high', evidence: 'JSESSIONID cookie found' });
    }
    if (/ASP\.NET_SessionId/i.test(setCookie)) {
      techs.push({ name: 'ASP.NET', category: 'Framework', confidence: 'high', evidence: 'ASP.NET session cookie found' });
    }
  }

  return techs;
}

// ============================================================================
// Path Probing Functions
// ============================================================================

/**
 * Check a single sensitive path by making a REAL HTTP request
 */
async function checkSensitivePath(
  baseUrl: string,
  sensitivePath: SensitivePath,
  timeout: number = DEFAULT_TIMEOUT
): Promise<PathScanResult> {
  try {
    const url = `${baseUrl.replace(/\/+$/, '')}${sensitivePath.path}`;
    const method = (sensitivePath.methods?.[0] || 'GET') as 'GET' | 'HEAD';

    const response = await makeRequest(url, method, timeout);
    const found = isFoundStatus(response.status);

    let evidence: string | undefined;
    if (found && response.body.length > 0) {
      evidence = truncate(response.body, 500);
    }

    return {
      path: sensitivePath.path,
      category: sensitivePath.category,
      description: sensitivePath.description,
      found,
      statusCode: response.status,
      contentLength: response.contentLength,
      responseTime: response.time,
      contentType: response.headers['content-type'] || 'unknown',
      riskLevel: found ? sensitivePath.riskLevel : 'INFO',
      evidence: found ? evidence : undefined,
      headers: found ? response.headers : undefined,
    };
  } catch (error) {
    return {
      path: sensitivePath.path,
      category: sensitivePath.category,
      description: sensitivePath.description,
      found: false,
      statusCode: 0,
      contentLength: 0,
      responseTime: 0,
      contentType: 'error',
      riskLevel: 'INFO',
    };
  }
}

/**
 * Probe multiple paths concurrently with rate limiting
 */
async function probeSensitivePaths(
  baseUrl: string,
  paths: SensitivePath[],
  concurrency: number = MAX_CONCURRENT,
  timeout: number = DEFAULT_TIMEOUT
): Promise<PathScanResult[]> {
  const results: PathScanResult[] = [];

  for (let i = 0; i < paths.length; i += concurrency) {
    const batch = paths.slice(i, i + concurrency);
    const batchResults = await Promise.all(
      batch.map(path => checkSensitivePath(baseUrl, path, timeout))
    );
    results.push(...batchResults);
  }

  return results;
}

// ============================================================================
// Main Scan Orchestration
// ============================================================================

/**
 * Execute a comprehensive information disclosure scan
 * This is the main entry point that coordinates all scanning activities
 */
async function executeDisclosureScan(config: ScanConfig): Promise<ScanResults> {
  const scanId = generateScanId();
  const startTime = new Date();
  console.log(`[${getTimestamp()}] Starting disclosure scan: ${scanId} -> ${config.targetUrl}`);

  const contentFindings: DisclosureFinding[] = [];
  const headerFindings: HeaderFinding[] = [];
  const pathFindings: PathScanResult[] = [];
  let technologies: TechnologyDetection[] = [];

  try {
    // Step 1: Fetch the main page and analyze content
    if (config.checkContentPatterns !== false) {
      console.log(`[${getTimestamp()}] Fetching main page for content analysis...`);
      const mainResponse = await makeRequest(
        config.targetUrl,
        'GET',
        config.timeout || DEFAULT_TIMEOUT,
        config.followRedirects || true
      );

      // Analyze body for sensitive patterns
      console.log(`[${getTimestamp()}] Analyzing response body (${mainResponse.body.length} bytes)...`);
      contentFindings.push(...analyzeResponseBody(
        mainResponse.body,
        config.targetUrl,
        config.customPatterns
      ));

      // Analyze headers for disclosure
      console.log(`[${getTimestamp()}] Analyzing response headers...`);
      headerFindings.push(...analyzeHeaders(mainResponse.headers, config.targetUrl));

      // Detect technologies
      technologies = detectTechnologies(
        mainResponse.body,
        mainResponse.headers,
        mainResponse.status
      );
    }

    // Step 2: Probe sensitive paths
    if (config.probePaths !== false) {
      console.log(`[${getTimestamp()}] Probing ${SENSITIVE_PATHS.length} sensitive paths...`);
      const pathsToCheck = config.excludeCategories
        ? SENSITIVE_PATHS.filter(p => !config.excludeCategories!.includes(p.category))
        : SENSITIVE_PATHS;

      pathFindings.push(...await probeSensitivePaths(
        config.targetUrl,
        pathsToCheck,
        config.maxConcurrency || MAX_CONCURRENT,
        config.timeout || DEFAULT_TIMEOUT
      ));
    }

  } catch (error) {
    console.error(`[${getTimestamp()}] Scan error:`, error);
  }

  const endTime = new Date();
  const totalDuration = endTime.getTime() - startTime.getTime();

  // Calculate summary statistics
  const allSeverities = [
    ...contentFindings.map(f => f.severity),
    ...headerFindings.map(f => f.severity),
    ...pathFindings.filter(f => f.found).map(f => f.riskLevel)
  ];

  const summary = {
    totalFindings: contentFindings.length + headerFindings.length + pathFindings.filter(f => f.found).length,
    criticalCount: allSeverities.filter(s => s === 'CRITICAL').length,
    highCount: allSeverities.filter(s => s === 'HIGH').length,
    mediumCount: allSeverities.filter(s => s === 'MEDIUM').length,
    lowCount: allSeverities.filter(s => s === 'LOW').length,
    infoCount: allSeverities.filter(s => s === 'INFO').length,
    pathsChecked: pathFindings.length,
    pathsFound: pathFindings.filter(f => f.found).length,
  };

  console.log(`[${getTimestamp()}] Scan complete: ${summary.totalFindings} findings`);

  return {
    targetUrl: config.targetUrl,
    scanId,
    startTime,
    endTime,
    totalDuration,
    contentFindings,
    headerFindings,
    pathFindings,
    summary,
    technologies,
  };
}

// ============================================================================
// HTTP Server API
// ============================================================================

const server = serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Content-Type': 'application/json',
    };

    // Handle preflight
    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // Health check
      if (path === '/health') {
        return Response.json({
          status: 'ok',
          service: 'disclosure-scanner',
          version: '2.0.0',
          timestamp: getTimestamp(),
        }, { headers: corsHeaders });
      }

      // Get service info
      if (path === '/' && req.method === 'GET') {
        return Response.json({
          service: 'Information Disclosure Scanner',
          version: '2.0.0',
          description: 'Production-ready security scanner for detecting information disclosure vulnerabilities',
          endpoints: {
            'POST /scan': 'Execute a full disclosure scan',
            'POST /scan/content': 'Analyze provided content for disclosures',
            'POST /scan/headers': 'Analyze provided headers for disclosures',
            'POST /scan/paths': 'Probe specific paths on a target',
            'GET /health': 'Health check',
            'GET /patterns': 'List available detection patterns',
            'GET /paths': 'List sensitive paths to probe',
          },
          features: [
            'Real HTTP requests to target URLs',
            'Content-based pattern matching for sensitive data',
            'HTTP header analysis for information disclosure',
            'Sensitive path probing (.git, .env, backups, etc.)',
            'Technology fingerprinting',
            'Credential and API key detection',
            'Debug information detection',
            'Version disclosure detection',
          ],
        }, { headers: corsHeaders });
      }

      // List available patterns
      if (path === '/patterns' && req.method === 'GET') {
        const patternSummary = DISCOVERY_PATTERNS.map(p => ({
          type: p.type,
          severity: p.severity,
          description: p.description,
        }));
        return Response.json({
          totalPatterns: DISCOVERY_PATTERNS.length,
          categories: [...new Set(DISCOVERY_PATTERNS.map(p => p.type))],
          patterns: patternSummary,
        }, { headers: corsHeaders });
      }

      // List sensitive paths
      if (path === '/paths' && req.method === 'GET') {
        const pathSummary = SENSITIVE_PATHS.map(p => ({
          path: p.path,
          category: p.category,
          riskLevel: p.riskLevel,
          description: p.description,
        }));
        return Response.json({
          totalPaths: SENSITIVE_PATHS.length,
          categories: [...new Set(SENSITIVE_PATHS.map(p => p.category))],
          paths: pathSummary,
        }, { headers: corsHeaders });
      }

      // Execute full scan
      if (path === '/scan' && req.method === 'POST') {
        const body = await req.json() as Partial<ScanConfig>;
        
        if (!body.targetUrl) {
          return Response.json({
            error: 'Missing required parameter: targetUrl',
            usage: { targetUrl: 'https://example.com', checkContentPatterns: true, checkHeaders: true, probePaths: true }
          }, { status: 400, headers: corsHeaders });
        }

        // Validate URL format
        try {
          new URL(body.targetUrl);
        } catch {
          return Response.json({
            error: 'Invalid URL format'
          }, { status: 400, headers: corsHeaders });
        }

        const results = await executeDisclosureScan({
          targetUrl: body.targetUrl,
          checkContentPatterns: body.checkContentPatterns ?? true,
          checkHeaders: body.checkHeaders ?? true,
          probePaths: body.probePaths ?? true,
          maxConcurrency: body.maxConcurrency ?? MAX_CONCURRENT,
          timeout: body.timeout ?? DEFAULT_TIMEOUT,
          followRedirects: body.followRedirects ?? true,
          customPatterns: body.customPatterns,
          excludeCategories: body.excludeCategories,
        });

        return Response.json(results, { headers: corsHeaders });
      }

      // Analyze provided content only (no network request needed)
      if (path === '/scan/content' && req.method === 'POST') {
        const body = await req.json() as { content: string; url?: string; customPatterns?: DiscoveryPattern[] };
        
        if (!body.content) {
          return Response.json({
            error: 'Missing required parameter: content'
          }, { status: 400, headers: corsHeaders });
        }

        const findings = analyzeResponseBody(body.content, body.url || 'provided-content', body.customPatterns);
        
        return Response.json({
          analyzed: true,
          contentLength: body.content.length,
          findings,
          summary: {
            totalFindings: findings.length,
            criticalCount: findings.filter(f => f.severity === 'CRITICAL').length,
            highCount: findings.filter(f => f.severity === 'HIGH').length,
            mediumCount: findings.filter(f => f.severity === 'MEDIUM').length,
            lowCount: findings.filter(f => f.severity === 'LOW').length,
          }
        }, { headers: corsHeaders });
      }

      // Analyze provided headers only
      if (path === '/scan/headers' && req.method === 'POST') {
        const body = await req.json() as { headers: Record<string, string>; url?: string };
        
        if (!body.headers) {
          return Response.json({
            error: 'Missing required parameter: headers'
          }, { status: 400, headers: corsHeaders });
        }

        const findings = analyzeHeaders(body.headers, body.url || 'provided-headers');
        
        return Response.json({
          analyzed: true,
          headerCount: Object.keys(body.headers).length,
          findings,
          summary: {
            totalFindings: findings.length,
            criticalCount: findings.filter(f => f.severity === 'CRITICAL').length,
            highCount: findings.filter(f => f.severity === 'HIGH').length,
          }
        }, { headers: corsHeaders });
      }

      // Probe specific paths only
      if (path === '/scan/paths' && req.method === 'POST') {
        const body = await req.json() as { 
          targetUrl: string; 
          paths?: string[];
          categories?: DisclosureCategory[];
          timeout?: number;
        };
        
        if (!body.targetUrl) {
          return Response.json({
            error: 'Missing required parameter: targetUrl'
          }, { status: 400, headers: corsHeaders });
        }

        let pathsToProbe = SENSITIVE_PATHS;
        
        if (body.paths && body.paths.length > 0) {
          pathsToProbe = SENSITIVE_PATHS.filter(sp => body.paths!.includes(sp.path));
        } else if (body.categories && body.categories.length > 0) {
          pathsToProbe = SENSITIVE_PATHS.filter(sp => body.categories!.includes(sp.category));
        }

        const results = await probeSensitivePaths(
          body.targetUrl,
          pathsToProbe,
          MAX_CONCURRENT,
          body.timeout || DEFAULT_TIMEOUT
        );

        return Response.json({
          targetUrl: body.targetUrl,
          pathsProbed: results.length,
          pathsFound: results.filter(r => r.found).length,
          results: results.filter(r => r.found), // Only return found items by default
          allResults: results, // Include all results for debugging
        }, { headers: corsHeaders });
      }

      // 404 for unknown routes
      return Response.json({
        error: 'Not Found',
        availableEndpoints: ['/', '/health', '/scan', '/scan/content', '/scan/headers', '/scan/paths', '/patterns', '/paths']
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Server error:', error);
      return Response.json({
        error: 'Internal Server Error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  },
});

console.log(`
╔══════════════════════════════════════════════════════════════════╗
║     INFORMATION DISCLOSURE SCANNER v2.0 - PRODUCTION READY       ║
╠══════════════════════════════════════════════════════════════════╣
║  ✓ Real HTTP requests to target URLs                             ║
║  ✓ Content pattern matching for sensitive data                  ║
║  ✓ HTTP header analysis                                         ║
║  ✓ Sensitive path probing (.git, .env, backups, etc.)           ║
║  ✓ Credential/API key detection                                 ║
║  ✓ Technology fingerprinting                                    ║
╠══════════════════════════════════════════════════════════════════╣
║  Server running on port: ${PORT}                                  ║
╚══════════════════════════════════════════════════════════════════╝
`);

export { server };
export default server;
