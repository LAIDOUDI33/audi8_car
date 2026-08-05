/**
 * Directory & File Discovery Module (Directory Buster)
 * A professional-grade security tool for discovering hidden directories and files
 * Similar to Gobuster, FFUF, Dirb
 * 
 * Port: 3030
 * Runtime: Bun
 */

import { serve } from 'bun';

// ============================================================================
// Types and Interfaces
// ============================================================================

/** Path classification types for discovered resources */
export enum PathClassification {
  DIRECTORY = 'DIRECTORY',
  FILE = 'FILE',
  API_ENDPOINT = 'API_ENDPOINT',
  BACKUP_FILE = 'BACKUP_FILE',
  CONFIG_FILE = 'CONFIG_FILE',
  SENSITIVE_FILE = 'SENSITIVE_FILE',
  ADMIN_PANEL = 'ADMIN_PANEL',
  DEBUG_ENDPOINT = 'DEBUG_ENDPOINT'
}

/** Status code categories */
export enum StatusCodeCategory {
  SUCCESS = 'SUCCESS',           // 2xx
  REDIRECT = 'REDIRECT',         // 3xx
  CLIENT_ERROR = 'CLIENT_ERROR', // 4xx
  SERVER_ERROR = 'SERVER_ERROR'  // 5xx
}

/** Discovery result for a single path */
export interface DiscoveryResult {
  path: string;
  url: string;
  statusCode: number;
  statusText: string;
  category: StatusCodeClassification;
  classification: PathClassification;
  contentLength: number;
  contentType: string | null;
  responseTime: number; // milliseconds
  redirectUrl: string | null;
  headers: Record<string, string>;
  timestamp: Date;
}

/** Scan configuration options */
export interface DirectoryBusterConfig {
  target: string;
  wordlist?: string[];
  customWordlist?: string[];
  extensions?: string[];
  includeExtensions?: boolean;
  recursive?: boolean;
  maxDepth?: number;
  concurrency?: number;
  timeout?: number;
  userAgent?: string;
  followRedirects?: boolean;
  filterStatusCodes?: number[];
  excludeStatusCodes?: number[];
  minSize?: number;
  maxSize?: number;
  maxResponseTime?: number;
  headers?: Record<string, string>;
}

/** Scan progress information */
export interface ScanProgress {
  scanId: string;
  target: string;
  status: 'idle' | 'running' | 'completed' | 'stopped' | 'error';
  totalPaths: number;
  scannedPaths: number;
  foundPaths: number;
  startTime: Date;
  elapsedTime: number;
  estimatedTimeRemaining: number;
  results: DiscoveryResult[];
  errors: string[];
}

/** Statistics summary */
export interface ScanStatistics {
  totalScanned: number;
  totalFound: number;
  byStatusCode: Record<number, number>;
  byClassification: Record<PathClassification, number>;
  averageResponseTime: number;
  minResponseTime: number;
  maxResponseTime: number;
  totalContentSize: number;
  scanDuration: number;
  pathsPerSecond: number;
}

// ============================================================================
// Built-in Wordlists
// ============================================================================

/** Common directories to discover */
const COMMON_DIRECTORIES = [
  'admin', 'administrator', 'admins', 'user', 'users', 'account', 'accounts',
  'login', 'logout', 'register', 'signup', 'signin', 'password', 'forgot',
  'backup', 'backups', 'old', 'archive', 'archives',
  'config', 'configuration', 'conf', 'settings', 'setup', 'install',
  'db', 'database', 'data', 'sql', 'mysql', 'mongodb', 'redis',
  'api', 'apis', 'v1', 'v2', 'v3', 'version', 'rest', 'graphql', 'graphiql',
  'swagger', 'swagger-ui', 'api-docs', 'docs', 'documentation', 'doc',
  'images', 'img', 'image', 'photo', 'photos', 'pic', 'pics', 'media',
  'css', 'js', 'javascript', 'scripts', 'static', 'assets', 'lib', 'vendor',
  'src', 'source', 'build', 'dist', 'out', 'output', 'public', 'www',
  'tmp', 'temp', 'temporary', 'cache', 'uploads', 'download', 'downloads',
  'include', 'includes', 'inc', 'components', 'modules', 'packages',
  'test', 'tests', 'testing', 'spec', 'specs', 'demo', 'example', 'examples',
  'dev', 'development', 'staging', 'prod', 'production', 'beta', 'alpha',
  'log', 'logs', 'debug', 'info', 'error', 'errors', 'trace', 'monitoring',
  'health', 'status', 'ping', 'metrics', 'stats', 'statistics', 'analytics',
  'search', 'find', 'query', 'feed', 'rss', 'xml', 'json', 'sitemap',
  'blog', 'news', 'post', 'posts', 'article', 'articles', 'page', 'pages',
  'shop', 'store', 'cart', 'checkout', 'order', 'orders', 'payment',
  'mail', 'email', 'inbox', 'message', 'messages', 'chat', 'contact',
  'help', 'support', 'faq', 'about', 'terms', 'privacy', 'legal',
  'wp-admin', 'wp-login', 'wp-content', 'wp-includes', 'wordpress',
  'phpmyadmin', 'pma', 'myadmin', 'mysql-admin',
  'server-status', 'server-info', 'phpinfo', 'info.php',
  '.git', '.svn', '.hg', '.env', '.htaccess', '.htpasswd',
  'web.config', 'robots.txt', 'sitemap.xml', 'crossdomain.xml',
  'console', 'terminal', 'shell', 'cmd', 'command', 'cgi-bin',
  'panel', 'cpanel', 'directadmin', 'plesk', 'webmin', 'virtualmin',
  'manager', 'management', 'dashboard', 'control', 'portal'
];

/** Sensitive files that may contain credentials or sensitive info */
const SENSITIVE_FILES = [
  '.env', '.env.local', '.env.production', '.env.development', '.env.staging',
  '.git/config', '.git/HEAD', '.git/index',
  '.htaccess', '.htpasswd', '.htgroup',
  '.DS_Store', '.bash_history', '.zsh_history', '.mysql_history',
  '.svn/entries', '.hg/hgrc',
  'id_rsa', 'id_dsa', 'authorized_keys', 'known_hosts',
  'web.config', 'app.config', 'appsettings.json',
  'config.php', 'config.yml', 'config.yaml', 'config.ini', 'config.json',
  'settings.py', 'settings.js', 'local.settings.json',
  'application.properties', 'bootstrap.yml', 'application.yml',
  'database.yml', 'database.json', 'db.sql', 'dump.sql', 'backup.sql',
  'credentials.json', 'secrets.json', 'keys.json', 'tokens.json',
  'webpack.config.js', 'gulpfile.js', 'Gruntfile.js',
  'package.json', 'package-lock.json', 'yarn.lock', 'composer.json',
  'Dockerfile', 'docker-compose.yml', 'docker-compose.override.yml',
  'Vagrantfile', 'terraform.tfstate', '.tfstate',
  'Jenkinsfile', '.travis.yml', '.gitlab-ci.yml', 'azure-pipelines.yml',
  '.npmrc', '.babelrc', '.eslintrc', '.prettierrc', 'tsconfig.json',
  'Makefile', 'CMakeLists.txt', 'pom.xml', 'build.gradle',
  'README.md', 'CHANGELOG.md', 'LICENSE', 'AUTHORS'
];

/** Backup file patterns */
const BACKUP_PATTERNS = [
  '.bak', '.backup', '.old', '.orig', '.save', '.copy', '.tmp',
  '.swp', '.swo', '~', '.cache',
  '.tar', '.tar.gz', '.tgz', '.zip', '.rar', '.7z', '.gz', '.bz2',
  '.sql', '.sql.gz', '.sql.bz2', '.sql.zip',
  '.1', '.2', '.3', '.4', '_backup', '_old', '_copy', '_new',
  '-backup', '-old', '-copy', '-v1', '-v2',
  'backup.zip', 'backup.tar.gz', 'db_backup.sql', 'wwwroot.zip',
  'site_backup', 'full_backup', 'incremental_backup'
];

/** API endpoint paths */
const API_ENDPOINTS = [
  '/api/', '/api/v1/', '/api/v2/', '/api/v3/',
  '/v1/', '/v2/', '/v3/', '/v1.0/', '/v2.0/',
  '/graphql', '/graphiql', '/playground',
  '/rest/', '/rest/v1/', '/rest/api/',
  '/swagger/', '/swagger-ui/', '/swagger-ui.html',
  '/api-docs', '/api-docs.json', '/openapi.json', '/openapi.yaml',
  '/health', '/healthcheck', '/healthz', '/ready', '/live', '/probe',
  '/metrics', '/prometheus', '/metrics/json',
  '/status', '/status.json', '/status.php',
  '/debug', '/debug/pprof/', '/debug/vars',
  '/actuator', '/actuator/env', '/actuator/configprops',
  '/actuator/heapdump', '/actuator/mappings', '/actuator/beans',
  '/_cluster/health', '/_nodes', '/_cat/indices',
  '/solr/admin/info', '/solr/admin/cores',
  '/admin/stats', '/admin/metrics', '/admin/info',
  '/rpc', '/xmlrpc.php', '/xmlrpc.php?rsd',
  '/wsdl', '?wsdl', '?WSDL',
  '/oauth/', '/oauth2/', '/authorize', '/token',
  '/auth/', '/authenticate', '/session', '/sessions/'
];

/** Configuration file patterns */
const CONFIG_FILES = [
  'config.php', 'config.inc', 'config.asp', 'config.aspx', 'config.jsp',
  'config.yml', 'config.yaml', 'config.ini', 'config.conf', 'config.cfg',
  'config.json', 'config.xml', 'config.toml', 'config.hcl',
  'app.config', 'app.yml', 'app.yaml', 'app.json', 'app.ini',
  'settings.py', 'settings.js', 'settings.json', 'settings.xml',
  'local_config', 'global_config', 'main_config',
  'database.conf', 'db.conf', 'db.ini', 'db.yml',
  'nginx.conf', 'apache.conf', 'httpd.conf',
  '.user.ini', 'php.ini', 'my.cnf', 'my.ini',
  'web.xml', 'context.xml', 'jetty.xml',
  'applicationHost.config', 'machine.config'
];

/** IDE and editor specific files */
const IDE_FILES = [
  '.DS_Store', 'Thumbs.db', 'Desktop.ini',
  '.idea/', '.vscode/', '.vs/',
  '.project', '.classpath', '.settings/',
  '*.suo', '*.user', '*.sln',
  '.fleet/', '.code-workspace',
  '*.xcworkspace/', '*.xcodeproj/',
  'nbproject/', '.iml',
  'Cargo.lock', 'Gopkg.lock', 'Podfile.lock'
];

/** Log file patterns */
const LOG_FILES = [
  'access.log', 'access_log', 'access.txt',
  'error.log', 'error_log', 'error.txt',
  'debug.log', 'debug_log', 'debug.txt',
  'app.log', 'application.log', 'system.log',
  'apache.log', 'nginx.log', 'httpd.log',
  'php_errors.log', 'php-fpm.log',
  'mysql.log', 'mysql_error.log',
  'audit.log', 'security.log', 'auth.log',
  'cron.log', 'mail.log', 'messages.log',
  'slow-query.log', 'query.log',
  'stdout.log', 'stderr.log', 'combined.log',
  'laravel.log', 'rails.log', 'django.log',
  'webpack-stats.json', 'eslint-report.json'
];

/** File extensions to test */
const DEFAULT_EXTENSIONS = [
  '', 'php', 'asp', 'aspx', 'jsp', 'jspx', 'cgi', 'pl', 'py', 'rb',
  'html', 'htm', 'js', 'json', 'xml', 'yaml', 'yml', 'ini', 'conf',
  'txt', 'log', 'bak', 'old', 'save', 'copy', 'tmp', 'swp',
  'sql', 'db', 'sqlite', 'sqlite3',
  'tar', 'gz', 'zip', 'rar', '7z', 'bz2',
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
  'png', 'jpg', 'jpeg', 'gif', 'ico', 'svg', 'webp',
  'css', 'scss', 'less', 'sass',
  'map', 'ts', 'tsx', 'jsx', 'vue', 'svelte'
];

// ============================================================================
// Path Classification Logic
// ============================================================================

/**
 * Classify a discovered path based on its characteristics
 * @param path - The discovered path
 * @param statusCode - HTTP status code
 * @param contentType - Content-Type header value
 * @returns The path classification
 */
function classifyPath(
  path: string,
  statusCode: number,
  contentType: string | null
): PathClassification {
  const lowerPath = path.toLowerCase();
  
  // Check for admin panels
  const adminPatterns = ['admin', 'manage', 'panel', 'cpanel', 'plesk', 'webmin', 'dashboard'];
  if (adminPatterns.some(p => lowerPath.includes(p))) {
    return PathClassification.ADMIN_PANEL;
  }
  
  // Check for debug endpoints
  const debugPatterns = ['debug', 'trace', 'console', 'test', 'dev', 'staging', 'phpinfo', 'server-status'];
  if (debugPatterns.some(p => lowerPath.includes(p))) {
    return PathClassification.DEBUG_ENDPOINT;
  }
  
  // Check for API endpoints
  const apiPatterns = ['/api/', '/v1/', '/v2/', '/v3/', '/graphql', '/rest/', '/swagger', '/openapi'];
  if (apiPatterns.some(p => lowerPath.includes(p) || lowerPath.startsWith(p))) {
    return PathClassification.API_ENDPOINT;
  }
  
  // Check for backup files
  const backupExtensions = ['.bak', '.backup', '.old', '.orig', '.save', '.copy', '.swp', '.tar', '.gz', '.zip', '.sql'];
  if (backupExtensions.some(ext => lowerPath.endsWith(ext)) || 
      lowerPath.includes('backup') || lowerPath.includes('.sql')) {
    return PathClassification.BACKUP_FILE;
  }
  
  // Check for config files
  const configPatterns = ['config', 'setting', '.env', '.htaccess', 'web.config', 'app.config', '.ini', '.conf', '.yml', '.yaml'];
  if (configPatterns.some(p => lowerPath.includes(p))) {
    return PathClassification.CONFIG_FILE;
  }
  
  // Check for sensitive files
  const sensitivePatterns = ['.git', '.svn', '.ds_store', '.htpasswd', 'credential', 'secret', 'key', 'password', 'private'];
  if (sensitivePatterns.some(p => lowerPath.includes(p))) {
    return PathClassification.SENSITIVE_FILE;
  }
  
  // Determine if directory or file based on trailing slash or common indicators
  if (path.endsWith('/') || !path.includes('.')) {
    return PathClassification.DIRECTORY;
  }
  
  return PathClassification.FILE;
}

/**
 * Categorize an HTTP status code
 * @param statusCode - HTTP status code
 * @returns Status code category
 */
function categorizeStatusCode(statusCode: number): StatusCodeClassification {
  if (statusCode >= 200 && statusCode < 300) return StatusCodeCategory.SUCCESS;
  if (statusCode >= 300 && statusCode < 400) return StatusCodeCategory.REDIRECT;
  if (statusCode >= 400 && statusCode < 500) return StatusCodeCategory.CLIENT_ERROR;
  return StatusCodeCategory.SERVER_ERROR;
}

/**
 * Get standard status text for a status code
 * @param statusCode - HTTP status code
 * @returns Standard status text
 */
function getStatusText(statusCode: number): string {
  const statusTexts: Record<number, string> = {
    200: 'OK',
    201: 'Created',
    204: 'No Content',
    301: 'Moved Permanently',
    302: 'Found',
    303: 'See Other',
    304: 'Not Modified',
    307: 'Temporary Redirect',
    308: 'Permanent Redirect',
    400: 'Bad Request',
    401: 'Unauthorized',
    403: 'Forbidden',
    404: 'Not Found',
    405: 'Method Not Allowed',
    406: 'Not Acceptable',
    407: 'Proxy Authentication Required',
    408: 'Request Timeout',
    409: 'Conflict',
    410: 'Gone',
    413: 'Payload Too Large',
    414: 'URI Too Long',
    415: 'Unsupported Media Type',
    422: 'Unprocessable Entity',
    423: 'Locked',
    429: 'Too Many Requests',
    500: 'Internal Server Error',
    502: 'Bad Gateway',
    503: 'Service Unavailable',
    504: 'Gateway Timeout',
    505: 'HTTP Version Not Supported'
  };
  return statusTexts[statusCode] || 'Unknown';
}

// ============================================================================
// Main Directory Buster Class
// ============================================================================

/**
 * DirectoryBuster - Main class for directory and file discovery
 * Provides comprehensive scanning capabilities with multiple configuration options
 */
class DirectoryBuster {
  private activeScans: Map<string, ScanProgress> = new Map();
  
  /**
   * Generate a unique scan ID
   * @returns Random scan ID string
   */
  private generateScanId(): string {
    return `scan_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`;
  }

  /**
   * Build complete list of paths to scan based on configuration
   * @param config - Scan configuration
   * @returns Array of paths to scan
   */
  private buildPathList(config: DirectoryBusterConfig): string[] {
    let baseWordlist: string[] = [];
    
    // Use custom wordlist if provided, otherwise use built-in
    if (config.customWordlist && config.customWordlist.length > 0) {
      baseWordlist = [...config.customWordlist];
    } else if (config.wordlist && config.wordlist.length > 0) {
      baseWordlist = [...config.wordlist];
    } else {
      // Combine all built-in wordlists
      baseWordlist = [
        ...COMMON_DIRECTORIES,
        ...SENSITIVE_FILES,
        ...CONFIG_FILES,
        ...LOG_FILES
      ];
    }
    
    // Remove duplicates and empty strings
    baseWordlist = [...new Set(baseWordlist.filter(w => w && w.trim()))];
    
    // Apply extensions if configured
    const extensions = config.extensions || [];
    const shouldIncludeExtensions = config.includeExtensions !== false;
    
    let paths: string[] = [];
    
    for (const word of baseWordlist) {
      if (shouldIncludeExtensions && extensions.length > 0) {
        // Test without extension first
        paths.push(`/${word}`);
        
        // Then test with each extension
        for (const ext of extensions) {
          if (ext && !word.endsWith(`.${ext}`)) {
            paths.push(`/${word}.${ext}`);
          }
        }
      } else {
        paths.push(`/${word}`);
      }
    }
    
    // Add API endpoints
    paths.push(...API_ENDPOINTS);
    
    // Remove duplicates while preserving order
    return [...new Set(paths)];
  }

  /**
   * Make an HTTP request to check if a path exists
   * @param url - Full URL to request
   * @param config - Scan configuration
   * @returns Discovery result or null if filtered out
   */
  private async checkPath(
    url: string,
    config: DirectoryBusterConfig
  ): Promise<DiscoveryResult | null> {
    const startTime = performance.now();
    
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), config.timeout || 10000);
      
      const headers: HeadersInit = {
        'User-Agent': config.userAgent || 'DirBuster/1.0 (Security Audit Tool)',
        'Accept': '*/*',
        'Accept-Language': 'en-US,en;q=0.9',
        ...(config.headers || {})
      };
      
      const response = await fetch(url, {
        method: 'GET',
        headers,
        signal: controller.signal,
        redirect: config.followRedirects !== false ? 'follow' : 'manual',
        verbose: false
      });
      
      clearTimeout(timeoutId);
      
      const endTime = performance.now();
      const responseTime = Math.round(endTime - startTime);
      
      // Get response info
      const statusCode = response.status;
      const contentType = response.headers.get('content-type');
      
      // Try to get content length from headers
      let contentLength = 0;
      const contentLengthHeader = response.headers.get('content-length');
      if (contentLengthHeader) {
        contentLength = parseInt(contentLengthHeader, 10) || 0;
      }
      
      // Extract all relevant headers
      const responseHeaders: Record<string, string> = {};
      response.headers.forEach((value, key) => {
        responseHeaders[key] = value;
      });
      
      // Get redirect URL if applicable
      let redirectUrl: string | null = null;
      if ([301, 302, 303, 307, 308].includes(statusCode)) {
        redirectUrl = response.headers.get('location') || null;
      }
      
      // Build result object
      const urlObj = new URL(url);
      const path = urlObj.pathname + urlObj.search;
      
      const result: DiscoveryResult = {
        path,
        url,
        statusCode,
        statusText: getStatusText(statusCode),
        category: categorizeStatusCode(statusCode),
        classification: classifyPath(path, statusCode, contentType),
        contentLength,
        contentType,
        responseTime,
        redirectUrl,
        headers: responseHeaders,
        timestamp: new Date()
      };
      
      // Apply filters
      if (!this.passesFilters(result, config)) {
        return null;
      }
      
      return result;
    } catch (error) {
      const endTime = performance.now();
      const responseTime = Math.round(endTime - startTime);
      
      // Return error as a special result or handle silently
      if (error instanceof Error && error.name === 'AbortError') {
        return null; // Timeout - skip this path
      }
      
      return null; // Network errors - skip
    }
  }

  /**
   * Check if a discovery result passes all configured filters
   * @param result - Discovery result to check
   * @param config - Scan configuration with filters
   * @returns True if result passes filters
   */
  private passesFilters(result: DiscoveryResult, config: DirectoryBusterConfig): boolean {
    // Filter by status codes (only include these)
    if (config.filterStatusCodes && config.filterStatusCodes.length > 0) {
      if (!config.filterStatusCodes.includes(result.statusCode)) {
        return false;
      }
    }
    
    // Exclude certain status codes
    if (config.excludeStatusCodes && config.excludeStatusCodes.length > 0) {
      if (config.excludeStatusCodes.includes(result.statusCode)) {
        return false;
      }
    }
    
    // Default: exclude 404 unless explicitly included
    if (result.statusCode === 404) {
      if (!config.filterStatusCodes?.includes(404)) {
        return false;
      }
    }
    
    // Filter by size
    if (config.minSize !== undefined && result.contentLength < config.minSize) {
      return false;
    }
    if (config.maxSize !== undefined && result.contentLength > config.maxSize) {
      return false;
    }
    
    // Filter by response time
    if (config.maxResponseTime !== undefined && result.responseTime > config.maxResponseTime) {
      return false;
    }
    
    return true;
  }

  /**
   * Execute a directory busting scan
   * @param config - Scan configuration
   * @returns Promise resolving to scan progress with results
   */
  async scan(config: DirectoryBusterConfig): Promise<ScanProgress> {
    const scanId = this.generateScanId();
    const targetUrl = config.target.replace(/\/+$/, ''); // Remove trailing slashes
    
    // Initialize progress
    const progress: ScanProgress = {
      scanId,
      target: targetUrl,
      status: 'running',
      totalPaths: 0,
      scannedPaths: 0,
      foundPaths: 0,
      startTime: new Date(),
      elapsedTime: 0,
      estimatedTimeRemaining: 0,
      results: [],
      errors: []
    };
    
    this.activeScans.set(scanId, progress);
    
    try {
      // Build path list
      const paths = this.buildPathList(config);
      progress.totalPaths = paths.length;
      
      const concurrency = config.concurrency || 10;
      const results: DiscoveryResult[] = [];
      
      // Process paths in batches for concurrency control
      for (let i = 0; i < paths.length; i += concurrency) {
        // Check if scan was stopped
        if (progress.status === 'stopped') {
          break;
        }
        
        const batch = paths.slice(i, i + concurrency);
        
        const batchResults = await Promise.allSettled(
          batch.map(async (path) => {
            const fullUrl = `${targetUrl}${path}`;
            return this.checkPath(fullUrl, config);
          })
        );
        
        // Process batch results
        for (const result of batchResults) {
          progress.scannedPaths++;
          
          if (result.status === 'fulfilled' && result.value !== null) {
            results.push(result.value);
            progress.foundPaths++;
          } else if (result.status === 'rejected') {
            // Log error but continue
            progress.errors.push(`${result.reason?.message || 'Unknown error'}`);
          }
        }
        
        // Update elapsed time
        progress.elapsedTime = Date.now() - progress.startTime.getTime();
        
        // Estimate remaining time
        if (progress.scannedPaths > 0) {
          const avgTimePerPath = progress.elapsedTime / progress.scannedPaths;
          progress.estimatedTimeRemaining = avgTimePerPath * (progress.totalPaths - progress.scannedPaths);
        }
      }
      
      // Sort results by interesting-ness (lower status codes first, then by size)
      results.sort((a, b) => {
        // Prioritize 200, then 301/302, then 403/401, then others
        const priorityOrder = [200, 201, 301, 302, 403, 401, 500, 503];
        const aPriority = priorityOrder.indexOf(a.statusCode);
        const bPriority = priorityOrder.indexOf(b.statusCode);
        
        if (aPriority !== bPriority) {
          return (aPriority === -1 ? 999 : aPriority) - (bPriority === -1 ? 999 : bPriority);
        }
        
        // Then sort by response time (faster = more likely real)
        return a.responseTime - b.responseTime;
      });
      
      progress.results = results;
      progress.status = 'completed';
      progress.elapsedTime = Date.now() - progress.startTime.getTime();
      
    } catch (error) {
      progress.status = 'error';
      progress.errors.push(error instanceof Error ? error.message : 'Unknown error occurred');
    }
    
    return progress;
  }

  /**
   * Stop a running scan
   * @param scanId - ID of scan to stop
   * @returns True if scan was stopped, false if not found
   */
  stopScan(scanId: string): boolean {
    const scan = this.activeScans.get(scanId);
    if (scan && scan.status === 'running') {
      scan.status = 'stopped';
      return true;
    }
    return false;
  }

  /**
   * Get current status of a scan
   * @param scanId - ID of scan to check
   * @returns Scan progress or null if not found
   */
  getScanStatus(scanId: string): ScanProgress | null {
    return this.activeScans.get(scanId) || null;
  }

  /**
   * Calculate statistics from scan results
   * @param results - Array of discovery results
   * @param duration - Total scan duration in ms
   * @returns Calculated statistics
   */
  calculateStatistics(results: DiscoveryResult[], duration: number): ScanStatistics {
    const byStatusCode: Record<number, number> = {};
    const byClassification: Record<string, number> = {};
    let totalResponseTime = 0;
    let minResponseTime = Infinity;
    let maxResponseTime = 0;
    let totalContentSize = 0;
    
    for (const result of results) {
      // Count by status code
      byStatusCode[result.statusCode] = (byStatusCode[result.statusCode] || 0) + 1;
      
      // Count by classification
      byClassification[result.classification] = (byClassification[result.classification] || 0) + 1;
      
      // Response time stats
      totalResponseTime += result.responseTime;
      minResponseTime = Math.min(minResponseTime, result.responseTime);
      maxResponseTime = Math.max(maxResponseTime, result.responseTime);
      
      // Content size
      totalContentSize += result.contentLength;
    }
    
    return {
      totalScanned: 0, // Will be set externally
      totalFound: results.length,
      byStatusCode,
      byClassification: byClassification as unknown as Record<PathClassification, number>,
      averageResponseTime: results.length > 0 ? Math.round(totalResponseTime / results.length) : 0,
      minResponseTime: minResponseTime === Infinity ? 0 : minResponseTime,
      maxResponseTime,
      totalContentSize,
      scanDuration: duration,
      pathsPerSecond: duration > 0 ? Math.round((results.length / duration) * 1000) : 0
    };
  }

  /**
   * Get available built-in wordlists
   * @returns Object containing all built-in wordlists
   */
  getBuiltInWordlists(): Record<string, string[]> {
    return {
      directories: COMMON_DIRECTORIES,
      sensitiveFiles: SENSITIVE_FILES,
      backups: BACKUP_PATTERNS,
      apiEndpoints: API_ENDPOINTS,
      configFiles: CONFIG_FILES,
      ideFiles: IDE_FILES,
      logFiles: LOG_FILES,
      extensions: DEFAULT_EXTENSIONS.filter(e => e)
    };
  }
}

// ============================================================================
// HTTP Server Setup
// ============================================================================

// Create global DirectoryBuster instance
const directoryBuster = new DirectoryBuster();

/**
 * Handle CORS headers for responses
 * @param response - Response to add CORS headers to
 * @returns Response with CORS headers
 */
function addCorsHeaders(response: Response): Response {
  const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Max-Age': '86400'
  };
  
  return new Response(response.body, {
    status: response.status,
    headers: { ...response.headers, ...corsHeaders }
  });
}

/**
 * Create a standardized JSON response
 * @param success - Whether operation succeeded
 * @param data - Response data
 * @param statusCode - HTTP status code
 * @param error - Optional error message
 * @returns Response object
 */
function createJsonResponse(success: boolean, data: unknown, statusCode = 200, error?: string): Response {
  const body: Record<string, unknown> = { success, data };
  if (error) body.error = error;
  
  return addCorsHeaders(new Response(JSON.stringify(body), {
    status: statusCode,
    headers: { 'Content-Type': 'application/json' }
  }));
}

/**
 * Parse JSON body from request
 * @param request - Request to parse
 * @returns Parsed JSON object or null
 */
async function parseBody<T>(request: Request): Promise<T | null> {
  try {
    const text = await request.text();
    return text ? JSON.parse(text) : null;
  } catch {
    return null;
  }
}

// Start the server
const server = serve({
  port: 3030,
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    
    // Handle preflight requests
    if (method === 'OPTIONS') {
      return addCorsHeaders(new Response(null, { status: 204 }));
    }
    
    try {
      // Health check endpoint
      if (path === '/health' && method === 'GET') {
        return createJsonResponse(true, {
          service: 'Directory Buster',
          version: '1.0.0',
          status: 'healthy',
          uptime: process.uptime(),
          activeScans: directoryBuster['activeScans'].size
        });
      }
      
      // Get built-in wordlists
      if (path === '/api/wordlists' && method === 'GET') {
        return createJsonResponse(true, directoryBuster.getBuiltInWordlists());
      }
      
      // Start a new scan
      if (path === '/api/scan' && method === 'POST') {
        const config = await parseBody<DirectoryBusterConfig>(request);
        
        if (!config || !config.target) {
          return createJsonResponse(false, null, 400, 'Missing required field: target');
        }
        
        // Validate target URL format
        try {
          new URL(config.target);
        } catch {
          return createJsonResponse(false, null, 400, 'Invalid target URL format');
        }
        
        // Start scan asynchronously
        const scanPromise = directoryBuster.scan(config);
        
        // Return scan ID immediately, user can poll for results
        const scanId = `scan_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`;
        
        // Store promise resolution
        scanPromise.then((progress) => {
          // Results are stored in memory
        }).catch((err) => {
          console.error('Scan error:', err);
        });
        
        // For simplicity in this implementation, we'll wait for completion
        // In production, you'd want true async processing
        const progress = await scanPromise;
        
        return createJsonResponse(true, {
          scanId: progress.scanId,
          status: progress.status,
          totalScanned: progress.scannedPaths,
          totalFound: progress.foundPaths,
          duration: progress.elapsedTime,
          results: progress.results,
          statistics: directoryBuster.calculateStatistics(progress.results, progress.elapsedTime),
          errors: progress.errors.length > 0 ? progress.errors : undefined
        });
      }
      
      // Quick scan with minimal config
      if (path === '/api/quick-scan' && method === 'POST') {
        const body = await parseBody<{ target: string; extensions?: string[] }>(request);
        
        if (!body?.target) {
          return createJsonResponse(false, null, 400, 'Missing required field: target');
        }
        
        const config: DirectoryBusterConfig = {
          target: body.target,
          extensions: body.extensions || ['php', 'asp', 'aspx', 'jsp', 'json', 'xml', 'bak', 'conf', 'sql'],
          concurrency: 20,
          timeout: 8000,
          filterStatusCodes: [200, 301, 302, 403, 401]
        };
        
        const progress = await directoryBuster.scan(config);
        
        return createJsonResponse(true, {
          scanId: progress.scanId,
          status: progress.status,
          totalScanned: progress.scannedPaths,
          totalFound: progress.foundPaths,
          duration: progress.elapsedTime,
          results: progress.results,
          statistics: directoryBuster.calculateStatistics(progress.results, progress.elapsedTime)
        });
      }
      
      // Comprehensive scan (all wordlists, more thorough)
      if (path === '/api/comprehensive-scan' && method === 'POST') {
        const body = await parseBody<{ target: string; maxDepth?: number }>(request);
        
        if (!body?.target) {
          return createJsonResponse(false, null, 400, 'Missing required field: target');
        }
        
        const config: DirectoryBusterConfig = {
          target: body.target,
          extensions: DEFAULT_EXTENSIONS.filter(e => e),
          recursive: true,
          maxDepth: body.maxDepth || 2,
          concurrency: 15,
          timeout: 10000,
          filterStatusCodes: [200, 201, 301, 302, 303, 307, 308, 401, 403, 500, 503]
        };
        
        const progress = await directoryBuster.scan(config);
        
        return createJsonResponse(true, {
          scanId: progress.scanId,
          status: progress.status,
          totalScanned: progress.scannedPaths,
          totalFound: progress.foundPaths,
          duration: progress.elapsedTime,
          results: progress.results,
          statistics: directoryBuster.calculateStatistics(progress.results, progress.elapsedTime)
        });
      }
      
      // Sensitive files scan
      if (path === '/api/sensitive-scan' && method === 'POST') {
        const body = await parseBody<{ target: string }>(request);
        
        if (!body?.target) {
          return createJsonResponse(false, null, 400, 'Missing required field: target');
        }
        
        const config: DirectoryBusterConfig = {
          target: body.target,
          customWordlist: [...SENSITIVE_FILES, ...BACKUP_PATTERNS, ...CONFIG_FILES],
          extensions: ['', 'bak', 'old', 'save', 'copy', 'sql', 'zip', 'tar.gz'],
          concurrency: 10,
          timeout: 8000,
          filterStatusCodes: [200, 301, 302, 403]
        };
        
        const progress = await directoryBuster.scan(config);
        
        return createJsonResponse(true, {
          scanId: progress.scanId,
          status: progress.status,
          totalScanned: progress.scannedPaths,
          totalFound: progress.foundPaths,
          duration: progress.elapsedTime,
          results: progress.results,
          statistics: directoryBuster.calculateStatistics(progress.results, progress.elapsedTime)
        });
      }
      
      // API endpoints discovery
      if (path === '/api/discover-apis' && method === 'POST') {
        const body = await parseBody<{ target: string }>(request);
        
        if (!body?.target) {
          return createJsonResponse(false, null, 400, 'Missing required field: target');
        }
        
        const config: DirectoryBusterConfig = {
          target: body.target,
          customWordlist: [...API_ENDPOINTS, ...COMMON_DIRECTORIES.filter(d => 
            d.includes('api') || d.includes('v1') || d.includes('v2')
          )],
          extensions: ['json', 'xml', 'yaml'],
          concurrency: 10,
          timeout: 8000,
          filterStatusCodes: [200, 301, 302, 403, 401]
        };
        
        const progress = await directoryBuster.scan(config);
        
        return createJsonResponse(true, {
          scanId: progress.scanId,
          status: progress.status,
          totalScanned: progress.scannedPaths,
          totalFound: progress.foundPaths,
          duration: progress.elapsedTime,
          results: progress.results,
          statistics: directoryBuster.calculateStatistics(progress.results, progress.elapsedTime)
        });
      }
      
      // Get scan statistics
      if (path === '/api/statistics' && method === 'GET') {
        const scanId = url.searchParams.get('scanId');
        
        if (scanId) {
          const scan = directoryBuster.getScanStatus(scanId);
          if (!scan) {
            return createJsonResponse(false, null, 404, 'Scan not found');
          }
          
          return createJsonResponse(true, {
            scanId: scan.scanId,
            status: scan.status,
            statistics: directoryBuster.calculateStatistics(scan.results, scan.elapsedTime)
          });
        }
        
        return createJsonResponse(false, null, 400, 'Missing query parameter: scanId');
      }
      
      // Stop a running scan
      if (path === '/api/stop' && method === 'POST') {
        const body = await parseBody<{ scanId: string }>(request);
        
        if (!body?.scanId) {
          return createJsonResponse(false, null, 400, 'Missing required field: scanId');
        }
        
        const stopped = directoryBuster.stopScan(body.scanId);
        
        if (stopped) {
          return createJsonResponse(true, { message: 'Scan stopped successfully' });
        }
        
        return createJsonResponse(false, null, 404, 'Scan not found or not running');
      }
      
      // 404 for unknown routes
      return createJsonResponse(false, null, 404, 'Endpoint not found');
      
    } catch (error) {
      console.error('Server error:', error);
      return createJsonResponse(
        false, 
        null, 
        500, 
        error instanceof Error ? error.message : 'Internal server error'
      );
    }
  }
});

console.log(`
╔═══════════════════════════════════════════════════════════╗
║           Directory & File Discovery Module              ║
║                   (Directory Buster)                      ║
╠═══════════════════════════════════════════════════════════╣
║  Server running on: http://localhost:3030                 ║
║                                                          ║
║  Endpoints:                                              ║
║  GET  /health              - Health check                ║
║  GET  /api/wordlists       - Built-in wordlists          ║
║  POST /api/scan            - Custom scan                 ║
║  POST /api/quick-scan      - Quick directory scan        ║
║  POST /api/comprehensive   - Full comprehensive scan     ║
║  POST /api/sensitive-scan  - Sensitive files scan        ║
║  POST /api/discover-apis   - API endpoints discovery     ║
║  GET  /api/statistics      - Scan statistics             ║
║  POST /api/stop            - Stop running scan           ║
╚═══════════════════════════════════════════════════════════╝
`);

export default server;
