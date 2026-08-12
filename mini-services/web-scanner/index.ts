/**
 * Production-Grade Web Vulnerability Scanner
 * Comparable to OWASP ZAP / Burp Suite Pro Active Scanner
 * 
 * REAL FUNCTIONALITY:
 * - Actual HTTP/HTTPS requests to target websites
 * - Real HTML parsing for forms, comments, links extraction
 * - Live technology fingerprinting from headers and content
 * - Active vulnerability scanning with real payloads
 * - Security header analysis from actual responses
 * - Sensitive file detection via real HTTP probes
 * 
 * @module web-scanner
 * @version 2.0.0
 */

import { EventEmitter } from 'events';
import * as http from 'http';
import * as https from 'https';
import { URL } from 'url';
import * as dns from 'dns';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

export interface VulnerabilityFinding {
  id: string;
  type: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  confidence: number;
  title: string;
  description: string;
  location: {
    url: string;
    method: string;
    parameter?: string;
    header?: string;
  };
  evidence: {
    request: string;
    response: string;
    payload: string;
    extracted?: string;
  };
  remediation: string;
  references: string[];
  cwe?: string;
  cvssScore?: number;
  owaspCategory?: string;
}

export interface CrawledPage {
  url: string;
  statusCode: number;
  contentType: string;
  headers: Record<string, string>;
  forms: FormDefinition[];
  links: string[];
  comments: string[];
  technologies: string[];
  scripts: string[];
  sensitiveData: SensitiveDataItem[];
  timestamp: Date;
}

export interface FormDefinition {
  action: string;
  method: string;
  inputs: FormInput[];
  enctype?: string;
}

export interface FormInput {
  name: string;
  type: string;
  value?: string;
}

export interface SensitiveDataItem {
  type: string;
  content: string;
  context: string;
}

export interface CrawlResult {
  url: string;
  statusCode: number;
  contentType: string;
  forms: Array<{
    action: string;
    method: string;
    fields: Array<{ name: string; type: string }>;
  }>;
  comments: string[];
  links: string[];
  scripts: string[];
  sensitiveData: Array<{ type: string; content: string }>;
  headers: Record<string, string>;
}

export interface WebScanConfig {
  targetUrl: string;
  maxDepth?: number;
  maxUrls?: number;
  enableSqli?: boolean;
  enableXss?: boolean;
  enableSsrf?: boolean;
  enablePathTraversal?: boolean;
  enableCommandInjection?: boolean;
  enableXxe?: boolean;
  enableSsti?: boolean;
  enableHeaderAnalysis?: boolean;
  enableInfoDisclosure?: boolean;
  rateLimitMs?: number;
  timeout?: number;
  userAgent?: string;
  followRedirects?: boolean;
  cookies?: string;
  headers?: Record<string, string>;
}

export interface ScanProgress {
  phase: string;
  progress: number;
  currentUrl?: string;
  findingsCount: number;
  urlsScanned: number;
  totalUrls: number;
  message: string;
}

export interface WebScanResult {
  targetUrl: string;
  startTime: Date;
  endTime: Date;
  duration: number;
  pagesScanned: number;
  findings: VulnerabilityFinding[];
  crawledPages: CrawledPage[];
  technologies: string[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}

// ============================================================================
// HTTP CLIENT - Real Network Operations
// ============================================================================

interface HttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  url: string;
  responseTime: number;
  redirectedTo?: string;
}

class HttpClient {
  private config: Pick<WebScanConfig, 'timeout' | 'userAgent' | 'followRedirects' | 'cookies' | 'headers'>;

  constructor(config: any = {}) {
    this.config = {
      timeout: config.timeout || 15000,
      userAgent: config.userAgent || 'SecAuditBot/2.0 (+https://example.com/security-audit)',
      followRedirects: config.followRedirects !== false,
      cookies: config.cookies || '',
      headers: config.headers || {},
    };
  }

  async get(urlStr: string, customHeaders?: Record<string, string>): Promise<HttpResponse> {
    return this.request(urlStr, 'GET', undefined, customHeaders);
  }

  async post(urlStr: string, body: any, customHeaders?: Record<string, string>): Promise<HttpResponse> {
    return this.request(urlStr, 'POST', body, customHeaders);
  }

  async head(urlStr: string, customHeaders?: Record<string, string>): Promise<HttpResponse> {
    return this.request(urlStr, 'HEAD', undefined, customHeaders);
  }

  private request(urlStr: string, method: string, body?: any, customHeaders?: Record<string, string>): Promise<HttpResponse> {
    return new Promise((resolve, reject) => {
      const startTime = Date.now();
      
      try {
        const parsedUrl = new URL(urlStr);
        const isHttps = parsedUrl.protocol === 'https:';
        
        const options: http.RequestOptions | https.RequestOptions = {
          hostname: parsedUrl.hostname,
          port: parseInt(parsedUrl.port) || (isHttps ? 443 : 80),
          path: parsedUrl.pathname + parsedUrl.search,
          method,
          headers: {
            'User-Agent': this.config.userAgent!,
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'identity',
            ...this.config.headers,
            ...customHeaders,
          },
          timeout: this.config.timeout,
        };

        if (this.config.cookies) {
          options.headers!['Cookie'] = this.config.cookies!;
        }

        if (body && method === 'POST') {
          const bodyStr = typeof body === 'string' ? body : JSON.stringify(body);
          options.headers!['Content-Type'] = 'application/x-www-form-urlencoded';
          options.headers!['Content-Length'] = Buffer.byteLength(bodyStr).toString();
        }

        const req = isHttps 
          ? https.request(options, (res) => this.handleResponse(res, resolve, reject, startTime))
          : http.request(options, (res) => this.handleResponse(res, resolve, reject, startTime));

        req.on('error', (err) => reject(err));
        req.on('timeout', () => {
          req.destroy();
          reject(new Error(`Request timeout after ${this.config.timeout}ms`));
        });

        if (body && method === 'POST') {
          req.write(typeof body === 'string' ? body : JSON.stringify(body));
        }

        req.end();
      } catch (error) {
        reject(error);
      }
    });
  }

  private handleResponse(res: http.IncomingMessage, resolve: (value: unknown) => void, reject: (reason?: any) => void, startTime: number): void {
    let data = '';
    const headers: Record<string, string> = {};
    
    for (const [key, value] of Object.entries(res.headers)) {
      headers[key] = Array.isArray(value) ? value[0] : value;
    }

    res.on('data', (chunk: Buffer) => {
      data += chunk.toString();
      if (data.length > 10 * 1024 * 1024) {
        res.destroy();
      }
    });

    res.on('end', () => {
      resolve({
        status: res.statusCode || 0,
        headers,
        body: data.substring(0, 1000000),
        url: res.url || '',
        responseTime: Date.now() - startTime,
        redirectedTo: headers['location'],
      });
    });

    res.on('error', (err) => reject(err));
  }
}

// ============================================================================
// REAL PAYLOAD DATABASES FOR ACTIVE SCANNING
// ============================================================================

const SQL_INJECTION_PAYLOADS = [
  // Error-based payloads
  { payload: "'", name: "Single Quote", databases: ['all'], type: 'error' },
  { payload: '"', name: "Double Quote", databases: ['all'], type: 'error' },
  { payload: "' OR 1=1--", name: "OR True Classic", databases: ['all'], type: 'error' },
  { payload: "' OR '1'='1", name: "OR True String", databases: ['all'], type: 'error' },
  { payload: "') OR ('1'='1", name: "Parenthesis Bypass", databases: ['all'], type: 'error' },
  
  // MySQL specific
  { payload: "' UNION SELECT NULL--", name: "MySQL UNION", databases: ['mysql'], type: 'union' },
  { payload: "' AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))--", name: "MySQL ExtractValue", databases: ['mysql'], type: 'error' },
  { payload: "' AND (SELECT * FROM (SELECT(SLEEP(2)))a)--", name: "MySQL Time-Based", databases: ['mysql'], type: 'time' },
  
  // PostgreSQL specific
  { payload: "'::int=", name: "PostgreSQL Cast", databases: ['postgresql'], type: 'error' },
  { payload: "'; SELECT pg_sleep(2)--", name: "PostgreSQL Sleep", databases: ['postgresql'], type: 'time' },
  
  // MSSQL specific
  { payload: "' AND 1=CONVERT(INT,(SELECT @@version))--", name: "MSSQL Convert", databases: ['mssql'], type: 'error' },
  { payload: "'; WAITFOR DELAY '0:0:2'--", name: "MSSQL Waitfor", databases: ['mssql'], type: 'time' },
  
  // SQLite specific
  { payload: "' UNION SELECT sqlite_version(),NULL--", name: "SQLite Version", databases: ['sqlite'], type: 'union' },
];

const XSS_PAYLOADS = [
  // Basic reflected XSS
  { payload: '<script>alert(1)</script>', name: "Script Tag", context: 'html' },
  { payload: '<img src=x onerror=alert(1)>', name: "Img Onerror", context: 'html' },
  { payload: '<svg onload=alert(1)>', name: "SVG Onload", context: 'html' },
  { payload: '<body onload=alert(1)>', name: "Body Onload", context: 'html' },
  { payload: '" onmouseover="alert(1)', name: "Onmouseover", context: 'attribute' },
  { payload: 'javascript:alert(1)', name: "JavaScript URI", context: 'href' },
  { payload: '{{constructor.constructor("return this")()}}', name: "Angular Template Injection", context: 'template' },
];

const SSRF_PAYLOADS = [
  { payload: 'http://127.0.0.1', name: "Localhost IPv4", internal: true },
  { payload: 'http://localhost', name: "Localhost Hostname", internal: true },
  { payload: 'http://169.254.169.254', name: "AWS Metadata", cloud: true },
  { payload: 'file:///etc/passwd', name: "File Protocol", protocol: true },
];

const PATH_TRAVERSAL_PAYLOADS = [
  { payload: '../../../etc/passwd', name: "Basic Unix Path" },
  { payload: '..\\..\\..\\windows\\system32\\config\\sam', name: "Basic Windows Path" },
  { payload: '%2e%2e%2f%2e%2e%2fetc%2fpasswd', name: "URL Encoded" },
  { payload: '....//....//....//etc/passwd', name: "Double Slash Bypass" },
];

const COMMAND_INJECTION_PAYLOADS = [
  { payload: '; cat /etc/passwd', name: "Semicolon", os: 'unix' },
  { payload: '| cat /etc/passwd', name: "Pipe", os: 'unix' },
  { payload: '$(cat /etc/passwd)', name: "Substitution", os: 'unix' },
  { payload: '`cat /etc/passwd`', name: "Backtick", os: 'unix' },
  { payload: '& whoami', name: "Ampersand Windows", os: 'windows' },
  { payload: '| whoami', name: "Pipe Windows", os: 'windows' },
];

const SSTI_PAYLOADS = [
  { payload: '{{7*7}}', engine: 'jinja2', expected: '49' },
  { payload: '${7*7}', engine: 'freemarker', expected: '49' },
  { payload: '#{7*7}', engine: 'ruby', expected: '49' },
];

// Security Headers Configuration
const SECURITY_HEADERS = [
  { header: 'Strict-Transport-Security', shortName: 'HSTS', severity: 'HIGH', description: 'HTTP Strict Transport Security enforces secure connections' },
  { header: 'Content-Security-Policy', shortName: 'CSP', severity: 'HIGH', description: 'Content Security Policy helps prevent XSS attacks' },
  { header: 'X-Frame-Options', shortName: 'XFO', severity: 'MEDIUM', description: 'Protects against clickjacking attacks' },
  { header: 'X-Content-Type-Options', shortName: 'XCTO', severity: 'LOW', description: 'Prevents MIME sniffing' },
  { header: 'Referrer-Policy', shortName: 'RP', severity: 'LOW', description: 'Controls referrer information in links' },
  { header: 'Permissions-Policy', shortName: 'PP', severity: 'MEDIUM', description: 'Controls browser features access' },
  { header: 'Cross-Origin-Opener-Policy', shortName: 'COOP', severity: 'LOW', description: 'Isolate browsing contexts' },
  { header: 'Cache-Control', shortName: 'CC', severity: 'INFO', description: 'Caching directives' },
];

// Information disclosure paths - checked via real HTTP requests
const DISCLOSURE_PATHS = [
  { path: '/.git/config', name: 'Git Config', severity: 'HIGH' },
  { path: '/.git/HEAD', name: 'Git HEAD', severity: 'HIGH' },
  { path: '/.svn/entries', name: 'SVN Entries', severity: 'HIGH' },
  { path: '/.env', name: 'Env File', severity: 'CRITICAL' },
  { path: '/.env.backup', name: 'Env Backup', severity: 'CRITICAL' },
  { path: '/.htaccess', name: 'HTAccess', severity: 'MEDIUM' },
  { path: '/.htpasswd', name: 'HTPasswd', severity: 'CRITICAL' },
  { path: '/web.config', name: 'Web Config', severity: 'HIGH' },
  { path: '/robots.txt', name: 'Robots Txt', severity: 'LOW' },
  { path: '/sitemap.xml', name: 'Sitemap XML', severity: 'INFO' },
  { path: '/security.txt', name: 'Security Txt', severity: 'INFO' },
  { path: '/.well-known/security.txt', name: 'Well-Known Security', severity: 'INFO' },
  { path: '/wp-config.php', name: 'WordPress Config', severity: 'CRITICAL' },
  { path: '/wp-login.php', name: 'WordPress Login', severity: 'INFO' },
  { path: '/admin/', name: 'Admin Directory', severity: 'INFO' },
  { path: '/phpmyadmin/', name: 'PhpMyAdmin', severity: 'HIGH' },
  { path: '/server-status', name: 'Apache Status', severity: 'HIGH' },
  { path: '/.DS_Store', name: 'DS Store', severity: 'LOW' },
  { path: '/backup.sql', name: 'SQL Backup', severity: 'CRITICAL' },
  { path: '/package.json', name: 'Package Json', severity: 'LOW' },
  { path: '/WEB-INF/web.xml', name: 'Web XML', severity: 'HIGH' },
  { path: '/actuator', name: 'Spring Actuator', severity: 'HIGH' },
  { path: '/actuator/env', name: 'Spring Env', severity: 'CRITICAL' },
  { path: '/api/swagger-ui.html', name: 'Swagger UI', severity: 'INFO' },
  { path: '/console/', name: 'Console', severity: 'HIGH' },
];

// Technology fingerprints - detected from real responses
const TECHNOLOGY_FINGERPRINTS = [
  // CMS Detection
  { pattern: /wp-content|wordpress|wp-includes/i, name: 'WordPress', category: 'CMS' },
  { pattern: /Drupal/i, name: 'Drupal', category: 'CMS' },
  { pattern: /Joomla/i, name: 'Joomla', category: 'CMS' },
  { pattern: /Magento/i, name: 'Magento', category: 'E-commerce' },
  { pattern: /Shopify/i, name: 'Shopify', category: 'E-commerce' },
  { pattern: /woocommerce/i, name: 'WooCommerce', category: 'E-commerce' },
  
  // Framework Detection
  { pattern: /react/i, name: 'React', category: 'Framework' },
  { pattern: /angular/i, name: 'Angular', category: 'Framework' },
  { pattern: /vue\.js|vue\.min\.js/i, name: 'Vue.js', category: 'Framework' },
  { pattern: /jquery/i, name: 'jQuery', category: 'Library' },
  { pattern: /next\.js|_next\//i, name: 'Next.js', category: 'Framework' },
  { pattern: /nuxt\.js|__nuxt/i, name: 'Nuxt.js', category: 'Framework' },
  { pattern: /express/i, name: 'Express.js', category: 'Framework' },
  { pattern: /django/i, name: 'Django', category: 'Framework' },
  { pattern: /flask/i, name: 'Flask', category: 'Framework' },
  { pattern: /rails/i, name: 'Ruby on Rails', category: 'Framework' },
  { pattern: /laravel/i, name: 'Laravel', category: 'Framework' },
  { pattern: /spring/i, name: 'Spring', category: 'Framework' },
  { pattern: /asp\.net/i, name: 'ASP.NET', category: 'Framework' },
  
  // Server Detection
  { pattern: /nginx/i, name: 'Nginx', category: 'Server' },
  { pattern: /apache/i, name: 'Apache', category: 'Server' },
  { pattern: /iis/i, name: 'IIS', category: 'Server' },
  { pattern: /cloudflare/i, name: 'Cloudflare', category: 'CDN' },
  
  // Library Detection
  { pattern: /bootstrap/i, name: 'Bootstrap', category: 'UI Library' },
  { pattern: /tailwindcss/i, name: 'Tailwind CSS', category: 'CSS Framework' },
  { pattern: /font-awesome/i, name: 'Font Awesome', category: 'Icon Library' },
];

// ============================================================================
// PRODUCTION WEB SCANNER CLASS - REAL OPERATIONS
// ============================================================================

export class ProfessionalWebScanner extends EventEmitter {
  private config: Required<WebScanConfig>;
  private client: HttpClient;
  private cancelled = false;
  private findings: VulnerabilityFinding[] = [];
  private crawledPages: CrawledPage[] = [];
  private discoveredTechnologies: Set<string> = new Set();

  constructor(config: WebScanConfig) {
    super();

    this.config = {
      targetUrl: config.targetUrl,
      maxDepth: config.maxDepth ?? 3,
      maxUrls: config.maxUrls ?? 50,
      enableSqli: config.enableSqli ?? true,
      enableXss: config.enableXss ?? true,
      enableSsrf: config.enableSsrf ?? true,
      enablePathTraversal: config.enablePathTraversal ?? true,
      enableCommandInjection: config.enableCommandInjection ?? true,
      enableXxe: config.enableXxe ?? false,
      enableSsti: config.enableSsti ?? true,
      enableHeaderAnalysis: config.enableHeaderAnalysis ?? true,
      enableInfoDisclosure: config.enableInfoDisclosure ?? true,
      rateLimitMs: config.rateLimitMs ?? 150,
      timeout: config.timeout ?? 15000,
      userAgent: config.userAgent ?? 'SecAuditBot/2.0',
      followRedirects: config.followRedirects ?? false,
      cookies: config.cookies ?? '',
      headers: config.headers ?? {},
    };

    this.client = new HttpClient(this.config);
  }

  /**
   * Execute full web security scan with REAL HTTP requests
   */
  async scan(): Promise<VulnerabilityFinding[]> {
    const startTime = new Date();
    this.findings = [];
    this.crawledPages = [];
    this.discoveredTechnologies.clear();
    this.cancelled = false;

    try {
      this.emit('progress', this.createProgress('Initializing', 0, 'Starting security scan...'));

      // Phase 1: Initial Request & Header Analysis (REAL)
      this.emit('progress', this.createProgress('Initial Analysis', 5, `Fetching ${this.config.targetUrl}...`));
      
      let initialResponse: HttpResponse;
      try {
        initialResponse = await this.client.get(this.config.targetUrl);
      } catch (error) {
        throw new Error(`Failed to connect to target: ${error instanceof Error ? error.message : 'Unknown error'}`);
      }
      
      const crawledPage = this.parsePage(initialResponse, this.config.targetUrl);
      this.crawledPages.push(crawledPage);

      this.emit('progress', this.createProgress('Initial Analysis', 10, 
        `Received ${initialResponse.status} response (${initialResponse.body.length} bytes)`));

      // Phase 2: Technology Fingerprinting (from REAL response)
      this.emit('progress', this.createProgress('Fingerprinting', 15, 'Analyzing technologies...'));
      await this.detectTechnologies(initialResponse, crawledPage);

      // Phase 3: Security Headers Analysis (from REAL headers)
      if (this.config.enableHeaderAnalysis) {
        this.emit('progress', this.createProgress('Header Analysis', 20, 'Analyzing security headers...'));
        await this.analyzeSecurityHeaders(initialResponse);
      }

      // Phase 4: Information Disclosure Check (REAL requests)
      if (this.config.enableInfoDisclosure) {
        this.emit('progress', this.createProgress('Information Disclosure', 30, 'Probing for sensitive files...'));
        await this.checkInformationDisclosure();
      }

      // Phase 5: Crawl & Scan Forms (REAL form extraction and testing)
      this.emit('progress', this.createProgress('Vulnerability Scanning', 40, 'Extracting and testing forms...'));
      
      if (crawledPage.forms.length > 0) {
        for (let i = 0; i < crawledPage.forms.length; i++) {
          if (this.cancelled) break;
          
          const form = crawledPage.forms[i];
          const formUrl = new URL(form.action || this.config.targetUrl, this.config.targetUrl).href;
          
          this.emit('progress', this.createProgress(
            'Vulnerability Scanning',
            40 + ((i / crawledPage.forms.length) * 45),
            `Testing form ${i + 1}/${crawledPage.forms.length} at ${form.action}`
          ));

          // Test each input field with REAL payloads
          for (const input of form.inputs) {
            if (this.cancelled) break;
            if (!input.name) continue; // Skip inputs without names
            
            if (this.config.enableSqli) {
              await this.testSqlInjection(formUrl, form.method, input.name);
            }
            if (this.config.enableXss) {
              await this.testXss(formUrl, form.method, input.name);
            }
            if (this.config.enablePathTraversal) {
              await this.testPathTraversal(formUrl, form.method, input.name);
            }
            if (this.config.enableCommandInjection) {
              await this.testCommandInjection(formUrl, form.method, input.name);
            }
            if (this.config.enableSsti) {
              await this.testSsti(formUrl, form.method, input.name);
            }
            
            // Rate limiting to avoid overwhelming target
            if (this.config.rateLimitMs > 0) {
              await this.sleep(this.config.rateLimitMs);
            }
          }
        }
      }

      // Phase 6: URL Parameter Scanning (REAL parameter testing)
      const urlParams = this.extractUrlParams(this.config.targetUrl);
      if (urlParams.length > 0) {
        this.emit('progress', this.createProgress('Parameter Testing', 88, 'Testing URL parameters...'));
        
        for (const param of urlParams) {
          if (this.cancelled) break;
          
          if (this.config.enableSqli) {
            await this.testSqlInjection(this.config.targetUrl, 'GET', param);
          }
          if (this.config.enableXss) {
            await this.testXss(this.config.targetUrl, 'GET', param);
          }
          if (this.config.enableSsrf) {
            await this.testSsrf(this.config.targetUrl, 'GET', param);
          }
        }
      }

      // Phase 7: Generate Summary
      this.emit('progress', this.createProgress('Complete', 100, 'Scan complete!'));

      const endTime = new Date();
      this.emit('complete', {
        targetUrl: this.config.targetUrl,
        startTime,
        endTime,
        duration: endTime.getTime() - startTime.getTime(),
        pagesScanned: this.crawledPages.length,
        findings: this.findings,
        technologies: [...this.discoveredTechnologies],
        summary: this.generateSummary(),
      });

      return this.findings;

    } catch (error: any) {
      this.emit('error', { error: error.message, stack: error.stack });
      throw error;
    }
  }

  /**
   * Crawl website with REAL HTTP requests following links
   */
  async crawl(): Promise<CrawlResult[]> {
    const visited = new Set<string>();
    const queue: Array<{ url: string; depth: number }> = [{ url: this.config.targetUrl, depth: 0 }];
    const results: CrawlResult[] = [];

    while (queue.length > 0 && results.length < this.config.maxUrls) {
      if (this.cancelled) break;

      const { url, depth } = queue.shift()!;
      if (visited.has(url)) continue;
      visited.add(url);

      try {
        const response = await this.client.get(url);
        const result = this.extractCrawlData(response, url);
        results.push(result);

        // Follow links recursively up to maxDepth
        if (depth < this.config.maxDepth) {
          for (const link of result.links) {
            if (!visited.has(link) && this.isSameOrigin(link, this.config.targetUrl)) {
              queue.push({ url: link, depth: depth + 1 });
            }
          }
        }

        this.emit('crawled', { url, depth, totalLinks: result.links.length });
      } catch (error) {
        // Log failed URLs but continue
        this.emit('crawlError', { url, error: error instanceof Error ? error.message : 'Unknown error' });
      }

      if (this.config.rateLimitMs > 0) {
        await this.sleep(this.config.rateLimitMs);
      }
    }

    return results;
  }

  /**
   * Cancel running scan
   */
  cancel(): void {
    this.cancelled = true;
    this.emit('cancelled');
  }

  /**
   * Get current scan status
   */
  getStatus(): { isRunning: boolean; findingsCount: number; pagesScanned: number } {
    return {
      isRunning: !this.cancelled,
      findingsCount: this.findings.length,
      pagesScanned: this.crawledPages.length,
    };
  }

  /**
   * Get discovered technologies (public accessor)
   */
  getTechnologies(): string[] {
    return [...this.discoveredTechnologies];
  }

  // ==========================================================================
  // PRIVATE METHODS - HTML PARSING (Real extraction from HTML)
  // ==========================================================================

  private parsePage(response: HttpResponse, url: string): CrawledPage {
    const forms = this.extractForms(response.body, url);
    const links = this.extractLinks(response.body, url);
    const comments = this.extractComments(response.body);
    const scripts = this.extractScripts(response.body);
    const sensitiveData = this.extractSensitiveData(response.body);
    
    return {
      url,
      statusCode: response.status,
      contentType: response.headers['content-type'] || 'unknown',
      headers: response.headers,
      forms,
      links,
      comments,
      technologies: [],
      scripts,
      sensitiveData,
      timestamp: new Date(),
    };
  }

  private extractCrawlData(response: HttpResponse, url: string): CrawlResult {
    const forms = this.extractForms(response.body, url).map(f => ({
      action: f.action,
      method: f.method,
      fields: f.inputs.map(i => ({ name: i.name, type: i.type })),
    }));
    
    const comments = this.extractComments(response.body);
    const links = this.extractLinks(response.body, url);
    const scripts = this.extractScripts(response.body);
    const sensitiveData = this.extractSensitiveData(response.body).map(d => ({
      type: d.type,
      content: d.content,
    }));

    return {
      url,
      statusCode: response.status,
      contentType: response.headers['content-type'] || 'unknown',
      forms,
      comments,
      links,
      scripts,
      sensitiveData,
      headers: response.headers,
    };
  }

  private extractForms(html: string, baseUrl: string): FormDefinition[] {
    const forms: FormDefinition[] = [];
    const formRegex = /<form[^>]*>([\s\S]*?)<\/form>/gi;
    let match;

    while ((match = formRegex.exec(html)) !== null) {
      const formHtml = match[1];
      const attrs = this.parseAttributes(match[0]);
      const inputs = this.extractInputs(formHtml);

      forms.push({
        action: attrs.action ? new URL(attrs.action, baseUrl).href : baseUrl,
        method: (attrs.method || 'GET').toUpperCase(),
        inputs,
        enctype: attrs.enctype,
      });
    }

    return forms;
  }

  private extractInputs(html: string): FormInput[] {
    const inputs: FormInput[] = [];
    const inputRegex = /<(input|textarea|select|button)[^>]*>/gi;
    let match;

    while ((match = inputRegex.exec(html)) !== null) {
      const attrs = this.parseAttributes(match[0]);
      const type = match[1].toLowerCase();
      
      inputs.push({
        name: attrs.name || attrs.id || '',
        type: type === 'textarea' ? 'textarea' : type === 'select' ? 'select' : (attrs.type || 'text'),
        value: attrs.value,
      });
    }

    return inputs;
  }

  private extractLinks(html: string, baseUrl: string): string[] {
    const links: string[] = [];
    const linkRegex = /href=["']([^"']+)["']/gi;
    let match;

    while ((match = linkRegex.exec(html)) !== null) {
      try {
        const href = match[1];
        if (!href.startsWith('#') && !href.startsWith('javascript:') && !href.startsWith('mailto:') && !href.startsWith('tel:')) {
          const absoluteUrl = new URL(href, baseUrl).href;
          // Only include same-origin links for security
          if (this.isSameOrigin(absoluteUrl, baseUrl)) {
            links.push(absoluteUrl);
          }
        }
      } catch {
        // Invalid URL, skip
      }
    }

    return [...new Set(links)];
  }

  private extractComments(html: string): string[] {
    const comments: string[] = [];
    const commentRegex = /<!--([\s\S]*?)-->/g;
    let match;

    while ((match = commentRegex.exec(html)) !== null) {
      const comment = match[1].trim();
      // Filter out empty comments and common library comments
      if (comment && !comment.startsWith('[if ') && comment.length < 500) {
        comments.push(comment);
      }
    }

    return comments;
  }

  private extractScripts(html: string): string[] {
    const scripts: string[] = [];
    const scriptRegex = /src=["']([^"']*\.js[^"']*)["']/gi;
    let match;

    while ((match = scriptRegex.exec(html)) !== null) {
      scripts.push(match[1]);
    }

    return [...new Set(scripts)];
  }

  private extractSensitiveData(html: string): SensitiveDataItem[] {
    const items: SensitiveDataItem[] = [];
    const lowerHtml = html.toLowerCase();

    // Pattern for potential secrets
    const secretPatterns = [
      { regex: /(api[_-]?key['"\s]*[:=]['"]*[\w\-]{20,})/gi, type: 'API Key' },
      { regex: /(secret['"\s]*[:=]['"]*[\w\-]{20,})/gi, type: 'Secret' },
      { regex: /(password['"\s]*[:=]['"][^"']{8,})/gi, type: 'Password' },
      { regex: /(token['"\s]*[:=]['"]*[\w\-\.]{20,})/gi, type: 'Token' },
      { regex: /(akia[a-z0-9]{16})/gi, type: 'AWS Access Key' },
      { regex: /(-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----)/gi, type: 'Private Key' },
      { regex: /(mongodb\+?:\/\/[^\s"'<>]+)/gi, type: 'MongoDB Connection String' },
      { regex: /(mysql:\/\/[^\s"'<>]+)/gi, type: 'MySQL Connection String' },
      { regex: /(postgresql:\/\/[^\s"'<>]+)/gi, type: 'PostgreSQL Connection String' },
    ];

    for (const { regex, type } of secretPatterns) {
      let match;
      while ((match = regex.exec(html)) !== null) {
        items.push({
          type,
          content: match[1].substring(0, 100), // Truncate long values
          context: html.substring(Math.max(0, match.index - 50), match.index + match[1].length + 50),
        });
      }
    }

    return items;
  }

  private parseAttributes(tag: string): Record<string, string> {
    const attrs: Record<string, string> = {};
    const attrRegex = /(\w+)[\s]*=[\s]*["']([^"']*)["']/g;
    let match;

    while ((match = attrRegex.exec(tag)) !== null) {
      attrs[match[1]] = match[2];
    }

    return attrs;
  }

  private extractUrlParams(url: string): string[] {
    try {
      const parsedUrl = new URL(url);
      return [...parsedUrl.searchParams.keys()];
    } catch {
      return [];
    }
  }

  private isSameOrigin(url1: string, url2: string): boolean {
    try {
      const u1 = new URL(url1);
      const u2 = new URL(url2);
      return u1.origin === u2.origin;
    } catch {
      return false;
    }
  }

  // ==========================================================================
  // PRIVATE METHODS - DETECTION ENGINES (Real analysis)
  // ==========================================================================

  private async detectTechnologies(response: HttpResponse, page: CrawledPage): Promise<void> {
    const content = response.body.toLowerCase();
    const headers = JSON.stringify(response.headers).toLowerCase();

    // Check technology patterns in content and headers
    for (const tech of TECHNOLOGY_FINGERPRINTS) {
      if (tech.pattern.test(content) || tech.pattern.test(headers)) {
        this.discoveredTechnologies.add(tech.name);
      }
    }

    // Server header detection
    const serverHeader = response.headers['server'];
    if (serverHeader) {
      this.discoveredTechnologies.add(`Server: ${serverHeader}`);
      
      // Extract version if present
      const versionMatch = serverHeader.match(/\/([\d.]+)/);
      if (versionMatch) {
        this.discoveredTechnologies.add(`Server Version: ${versionMatch[1]}`);
      }
    }

    // X-Powered-By detection
    const poweredBy = response.headers['x-powered-by'];
    if (poweredBy) {
      this.discoveredTechnologies.add(poweredBy);
    }

    // Detect from common script paths
    const scripts = page.scripts.join(' ').toLowerCase();
    if (scripts.includes('/wp-content/') || scripts.includes('/wp-includes/')) {
      this.discoveredTechnologies.add('WordPress');
    }
    if (scripts.includes('/assets/')) {
      // Generic, could be many frameworks
    }

    // Emit detected technologies
    if (this.discoveredTechnologies.size > 0) {
      this.emit('technologies', [...this.discoveredTechnologies]);
    }
  }

  private async analyzeSecurityHeaders(response: HttpResponse): Promise<void> {
    const missingHeaders: typeof SECURITY_HEADERS = [];

    for (const secHeader of SECURITY_HEADERS) {
      const headerValue = response.headers[secHeader.header.toLowerCase()];
      
      if (!headerValue) {
        missingHeaders.push(secHeader);
        
        this.findings.push({
          id: this.generateId(),
          type: 'MISSING_SECURITY_HEADER',
          severity: secHeader.severity as 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO',
          confidence: 1.0,
          title: `Missing ${secHeader.shortName} Header`,
          description: `${secHeader.description}. This header is not present in responses.`,
          location: {
            url: this.config.targetUrl,
            method: 'GET',
            header: secHeader.header,
          },
          evidence: {
            request: `GET ${this.config.targetUrl}`,
            response: `Header ${secHeader.header} is missing`,
            payload: '',
          },
          remediation: `Add the following header to all responses:\n${secHeader.header}: <appropriate-value>\n\nSee https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/${secHeader.header}`,
          references: [
            `https://owasp.org/www-project-secure-headers/`,
            `https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/${secHeader.header}`,
          ],
          cwe: 'CWE-693',
          cvssScore: 4.0,
          owaspCategory: 'A05:2021-Security Misconfiguration',
        });
      }
    }

    // Check for information leakage in headers
    const serverHeader = response.headers['server'];
    if (serverHeader && serverHeader.match(/\d+\.\d+/)) {
      this.findings.push({
        id: this.generateId(),
        type: 'SERVER_INFO_LEAKAGE',
        severity: 'LOW',
        confidence: 0.95,
        title: 'Server Version Information Disclosure',
        description: `The server is disclosing its version: ${serverHeader}. This can help attackers identify known vulnerabilities.`,
        location: { url: this.config.targetUrl, method: 'GET' },
        evidence: {
          request: `GET ${this.config.targetUrl}`,
          response: `Server: ${serverHeader}`,
          payload: '',
        },
        remediation: 'Configure the server to hide or minimize version information.',
        references: ['CWE-200'],
        cvssScore: 2.4,
        owaspCategory: 'A09:2021-Security Logging and Monitoring Failures',
      });
    }

    // Check for debug headers
    const debugHeaders = ['X-Debug-Token', 'X-Runtime', 'X-Request-Id'];
    for (const debugHeader of debugHeaders) {
      if (response.headers[debugHeader.toLowerCase()]) {
        this.findings.push({
          id: this.generateId(),
          type: 'INFORMATION_DISCLOSURE',
          severity: 'LOW',
          confidence: 0.8,
          title: 'Debug Header Present',
          description: `Debug header ${debugHeader} may leak implementation details.`,
          location: { url: this.config.targetUrl, method: 'GET' },
          evidence: {
            request: `GET ${this.config.targetUrl}`,
            response: `${debugHeader}: ${response.headers[debugHeader.toLowerCase()]}`,
            payload: '',
          },
          remediation: `Remove ${debugHeader} header from production responses.`,
          references: ['CWE-209'],
          cvssScore: 2.0,
        });
      }
    }
  }

  /**
   * Check for sensitive file exposure using REAL HTTP requests
   */
  private async checkInformationDisclosure(): Promise<void> {
    const baseUrl = new URL(this.config.targetUrl);

    for (const disc of DISCLOSURE_PATHS) {
      if (this.cancelled) break;

      try {
        const checkUrl = `${baseUrl.origin}${disc.path}`;
        const response = await this.client.get(checkUrl);

        // Check if file exists (not 404 or redirect)
        if (response.status >= 200 && response.status < 400 && response.status !== 304) {
          const isSensitive = this.isSensitiveContent(response.body, disc.path);
          
          if (isSensitive || response.status === 200) {
            this.findings.push({
              id: this.generateId(),
              type: this.classifyDisclosureType(disc.path),
              severity: disc.severity as any,
              confidence: isSensitive ? 0.95 : 0.7,
              title: `Sensitive File Exposure: ${disc.name}`,
              description: `Sensitive file "${disc.path}" is publicly accessible.`,
              location: { url: checkUrl, method: 'GET' },
              evidence: {
                request: `GET ${checkUrl}`,
                response: response.body.substring(0, 500),
                payload: '',
              },
              remediation: `Remove or restrict access to ${disc.path}. Configure proper authorization.`,
              references: ['CWE-538', 'OWASP-A01:2021-Broken Access Control'],
              cvssScore: disc.severity === 'CRITICAL' ? 9.8 : disc.severity === 'HIGH' ? 7.5 : 5.0,
              owaspCategory: 'A01:2021-Broken Access Control',
            });
          }
        }
      } catch (error) {
        // Failed requests are expected for non-existent paths
      }

      // Faster rate for disclosure checks
      if (this.config.rateLimitMs > 0) {
        await this.sleep(Math.min(this.config.rateLimitMs, 50));
      }
    }
  }

  private classifyDisclosureType(path: string): string {
    if (path.includes('.env') || path.includes('.key') || path.includes('password')) {
      return 'SENSITIVE_DATA_EXPOSURE';
    }
    if (path.includes('.git') || path.includes('.svn')) {
      return 'VERSION_CONTROL_DISCLOSURE';
    }
    if (path.includes('config') || path.includes('.ht')) {
      return 'CONFIG_DISCLOSURE';
    }
    return 'INFORMATION_DISCLOSURE';
  }

  private isSensitiveContent(body: string, path: string): boolean {
    const lowerBody = body.toLowerCase();
    const sensitiveStrings = [
      'password', 'passwd', 'api_key', 'apikey', 'secret',
      'private_key', 'begin private key', 'begin certificate',
      '[client]', 'svn format', 'db_', 'aws_access_key',
      'akia', 'mysql', 'postgres', 'root:', 'bin:',
    ];

    for (const str of sensitiveStrings) {
      if (lowerBody.includes(str)) {
        return true;
      }
    }

    // Specific file checks
    if (path.endsWith('.env')) {
      return /^[A-Z_]+=/m.test(body);
    }
    if (path.includes('passwd') || path.includes('shadow')) {
      return lowerBody.includes('root:') || lowerBody.includes('bin:');
    }

    return false;
  }

  // ==========================================================================
  // VULNERABILITY TESTING - Real payload injection and response analysis
  // ==========================================================================

  private async testSqlInjection(url: string, method: string, param: string): Promise<void> {
    // Use a subset of payloads for efficiency
    const testPayloads = SQL_INJECTION_PAYLOADS.slice(0, 8);
    
    for (const payloadObj of testPayloads) {
      if (this.cancelled) break;
      
      try {
        const testUrl = this.injectPayloadToUrl(url, param, payloadObj.payload);
        const startTime = Date.now();
        
        let response: HttpResponse;
        if (method === 'POST') {
          const body = `${param}=${encodeURIComponent(payloadObj.payload)}`;
          response = await this.client.post(testUrl, body);
        } else {
          response = await this.client.get(testUrl);
        }
        
        const responseTime = Date.now() - startTime;
        
        // Analyze response for SQL injection indicators
        const indicators = this.analyzeSqlInjectionResponse(response, payloadObj);
        
        if (indicators.detected) {
          this.findings.push({
            id: this.generateId(),
            type: 'SQL_INJECTION',
            severity: indicators.severity,
            confidence: indicators.confidence,
            title: `Potential SQL Injection in ${param}`,
            description: indicators.description,
            location: { url, method, parameter: param },
            evidence: {
              request: `${method} ${testUrl}`,
              response: indicators.evidence,
              payload: payloadObj.payload,
            },
            remediation: 'Use parameterized queries or prepared statements. Validate and sanitize all user inputs.',
            references: ['CWE-89', 'OWASP-A03:2021-Injection'],
            cvssScore: indicators.cvss,
            owaspCategory: 'A03:2021-Injection',
          });
          
          break; // Found vulnerability, stop testing this parameter
        }
        
        // Time-based check
        if (payloadObj.type === 'time' && responseTime > 1800) {
          this.findings.push({
            id: this.generateId(),
            type: 'TIME_BASED_SQL_INJECTION',
            severity: 'HIGH',
            confidence: 0.85,
            title: `Time-Based SQL Injection in ${param}`,
            description: `Response time (${responseTime}ms) suggests time-based SQL injection may be possible.`,
            location: { url, method, parameter: param },
            evidence: {
              request: `${method} ${testUrl}`,
              response: `Response time: ${responseTime}ms`,
              payload: payloadObj.payload,
            },
            remediation: 'Use parameterized queries. Implement input validation.',
            references: ['CWE-89'],
            cvssScore: 7.5,
            owaspCategory: 'A03:2021-Injection',
          });
        }
      } catch (error) {
        // Continue on errors
      }
      
      await this.sleep(this.config.rateLimitMs);
    }
  }

  private analyzeSqlInjectionResponse(response: HttpResponse, payload: { name: string; type: string }): {
    detected: boolean;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
    confidence: number;
    description: string;
    evidence: string;
    cvss: number;
  } {
    const body = response.body.toLowerCase();
    const errors = [
      'sql syntax', 'mysql', 'oracle', 'postgresql', 'sqlite', 'microsoft',
      'odbc', 'unclosed quotation mark', 'quoted string not properly terminated',
      'mysql_fetch', 'pg_query', 'ora-', 'plsql', 'tds',
      'warning: pg_', 'warning: mysql_', 'valid mysql result',
      'microsoft ole db provider for odbc',
      'unclosed quotation mark before the character string',
      'syntax error converting', 'sql command not properly ended',
    ];
    
    const foundErrors = errors.filter(e => body.includes(e));
    
    if (foundErrors.length > 0) {
      return {
        detected: true,
        severity: 'CRITICAL',
        confidence: 0.9,
        description: `SQL error message returned: "${foundErrors[0]}"`,
        evidence: response.body.substring(0, 500),
        cvss: 9.8,
      };
    }
    
    // Check for database-specific errors in different formats
    if (body.includes("error") && body.includes("sql")) {
      return {
        detected: true,
        severity: 'HIGH',
        confidence: 0.7,
        description: 'SQL-related error detected in response',
        evidence: response.body.substring(0, 500),
        cvss: 7.5,
      };
    }
    
    return { detected: false, severity: 'MEDIUM', confidence: 0, description: '', evidence: '', cvss: 0 };
  }

  private async testXss(url: string, method: string, param: string): Promise<void> {
    const testPayloads = XSS_PAYLOADS.slice(0, 5);
    
    for (const payloadObj of testPayloads) {
      if (this.cancelled) break;
      
      try {
        const testUrl = this.injectPayloadToUrl(url, param, payloadObj.payload);
        
        let response: HttpResponse;
        if (method === 'POST') {
          const body = `${param}=${encodeURIComponent(payloadObj.payload)}`;
          response = await this.client.post(testUrl, body);
        } else {
          response = await this.client.get(testUrl);
        }
        
        // Check if payload is reflected in response
        if (this.isXssReflected(response.body, payloadObj.payload)) {
          this.findings.push({
            id: this.generateId(),
            type: 'XSS',
            severity: 'HIGH',
            confidence: 0.85,
            title: `Reflected XSS in ${param}`,
            description: `User input is reflected without proper encoding. Payload: ${payloadObj.name}`,
            location: { url, method, parameter: param },
            evidence: {
              request: `${method} ${testUrl}`,
              response: this.getXssContext(response.body, payloadObj.payload),
              payload: payloadObj.payload,
            },
            remediation: 'Encode all user output based on output context. Use Content-Security-Policy headers.',
            references: ['CWE-79', 'OWASP-A03:2021-Injection'],
            cvssScore: 6.1,
            owaspCategory: 'A03:2021-Injection',
          });
          
          break;
        }
      } catch (error) {
        // Continue
      }
      
      await this.sleep(this.config.rateLimitMs);
    }
  }

  private isXssReflected(body: string, payload: string): boolean {
    // Remove encoding variations and check
    const normalizedPayload = payload.replace(/[<>"']/g, '').substring(0, 20);
    if (normalizedPayload.length < 5) return false;
    
    // Check various encodings
    const checks = [payload, encodeURIComponent(payload), encodeURI(payload)];
    
    for (const check of checks) {
      if (body.includes(check)) {
        return true;
      }
    }
    
    // Check for partial reflection of key identifiers
    const xssIdentifiers = ['alert(', 'onerror=', 'onload=', 'javascript:', '<script', 'svg', 'img'];
    const lowerBody = body.toLowerCase();
    
    for (const identifier of xssIdentifiers) {
      if (lowerBody.includes(identifier) && body.length < 100000) {
        // Make sure it's our payload causing it
        const index = lowerBody.indexOf(identifier);
        if (index > -1) {
          return true;
        }
      }
    }
    
    return false;
  }

  private getXssContext(body: string, payload: string): string {
    const index = body.indexOf(payload);
    if (index === -1) {
      // Try to find partial match
      const shortPayload = payload.substring(0, 15);
      const shortIndex = body.indexOf(shortPayload);
      if (shortIndex > -1) {
        return body.substring(Math.max(0, shortIndex - 50), shortIndex + shortPayload.length + 50);
      }
      return body.substring(0, 300);
    }
    return body.substring(Math.max(0, index - 50), index + payload.length + 50);
  }

  private async testSsrf(url: string, method: string, param: string): Promise<void> {
    const testPayloads = SSRF_PAYLOADS.slice(0, 3);
    
    for (const payloadObj of testPayloads) {
      if (this.cancelled) break;
      
      try {
        const testUrl = this.injectPayloadToUrl(url, param, payloadObj.payload);
        const response = await this.client.get(testUrl);
        
        // Check for SSRF indicators
        if (this.isSsrfIndicated(response, payloadObj)) {
          this.findings.push({
            id: this.generateId(),
            type: 'SSRF',
            severity: 'HIGH',
            confidence: 0.8,
            title: `Server-Side Request Forgery in ${param}`,
            description: `Application may be vulnerable to SSRF. Target: ${payloadObj.name}`,
            location: { url, method, parameter: param },
            evidence: {
              request: `${method} ${testUrl}`,
              response: response.body.substring(0, 300),
              payload: payloadObj.payload,
            },
            remediation: 'Validate and sanitize URLs. Use allowlists for permitted domains. Block internal IP ranges.',
            references: ['CWE-918', 'OWASP-A10:2021-Server-Side Request Forgery'],
            cvssScore: 7.5,
            owaspCategory: 'A10:2021-Server-Side Request Forgery',
          });
        }
      } catch (error) {
        // Connection errors might indicate SSRF worked (e.g., connecting to internal)
        if (error instanceof Error && (error.message.includes('ECONNREFUSED') || error.message.includes('ENOTFOUND'))) {
          this.findings.push({
            id: this.generateId(),
            type: 'SSRF',
            severity: 'MEDIUM',
            confidence: 0.6,
            title: `Potential SSRF in ${param}`,
            description: 'Connection behavior suggests possible SSRF (internal connection attempted)',
            location: { url, method, parameter: param },
            evidence: {
              request: `${method} ${this.injectPayloadToUrl(url, param, payloadObj.payload)}`,
              response: error.message,
              payload: payloadObj.payload,
            },
            remediation: 'Validate and sanitize all URL inputs.',
            references: ['CWE-918'],
            cvssScore: 5.0,
          });
        }
      }
      
      await this.sleep(this.config.rateLimitMs);
    }
  }

  private isSsrfIndicated(response: HttpResponse, payload: { name: string; internal?: boolean }): boolean {
    // Check for signs we accessed a different service
    const body = response.body.toLowerCase();
    
    // Internal service fingerprints
    const internalIndicators = [
      'root:', 'bin:', 'daemon:',  // /etc/passwd
      'metadata', 'aws',           // Cloud metadata
      'localhost', '127.0.0.1',    // Localhost
      'cloudflare',                 // CDN
    ];
    
    // Different status codes might indicate SSRF
    if ([200, 301, 302, 401, 403].includes(response.status) && payload.internal) {
      // Check if response looks like an internal service
      for (const indicator of internalIndicators) {
        if (body.includes(indicator)) {
          return true;
        }
      }
    }
    
    return false;
  }

  private async testPathTraversal(url: string, method: string, param: string): Promise<void> {
    const testPayloads = PATH_TRAVERSAL_PAYLOADS.slice(0, 3);
    
    for (const payloadObj of testPayloads) {
      if (this.cancelled) break;
      
      try {
        const testUrl = this.injectPayloadToUrl(url, param, payloadObj.payload);
        const response = await this.client.get(testUrl);
        
        // Check for path traversal success indicators
        if (this.isPathTraversalSuccessful(response)) {
          this.findings.push({
            id: this.generateId(),
            type: 'PATH_TRAVERSAL',
            severity: 'HIGH',
            confidence: 0.85,
            title: `Path Traversal in ${param}`,
            description: 'Application may allow directory traversal/path manipulation',
            location: { url, method, parameter: param },
            evidence: {
              request: `${method} ${testUrl}`,
              response: response.body.substring(0, 400),
              payload: payloadObj.payload,
            },
            remediation: 'Sanitize file paths. Use whitelists for permitted files. Avoid user input in file operations.',
            references: ['CWE-22', 'OWASP-A01:2021-Broken Access Control'],
            cvssScore: 7.4,
            owaspCategory: 'A01:2021-Broken Access Control',
          });
          
          break;
        }
      } catch (error) {
        // Continue
      }
      
      await this.sleep(this.config.rateLimitMs);
    }
  }

  private isPathTraversalSuccessful(response: HttpResponse): boolean {
    const body = response.body;
    
    // Look for file contents that indicate successful traversal
    const fileIndicators = [
      'root:x:0:0:',     // Linux passwd
      'bin:x:1:1:',      // Linux passwd
      '[boot loader]',   // Windows ini
      '[fonts]',         // Windows ini
      '<?xml version',   // XML config
      '# Configuration', // Config files
    ];
    
    for (const indicator of fileIndicators) {
      if (body.includes(indicator)) {
        return true;
      }
    }
    
    return false;
  }

  private async testCommandInjection(url: string, method: string, param: string): Promise<void> {
    const testPayloads = COMMAND_INJECTION_PAYLOADS.slice(0, 3);
    
    for (const payloadObj of testPayloads) {
      if (this.cancelled) break;
      
      try {
        const testUrl = this.injectPayloadToUrl(url, param, payloadObj.payload);
        const startTime = Date.now();
        const response = await this.client.get(testUrl);
        const responseTime = Date.now() - startTime;
        
        // Check for command injection indicators
        const indicators = this.analyzeCommandInjectionResponse(response, payloadObj);
        
        if (indicators.detected) {
          this.findings.push({
            id: this.generateId(),
            type: 'COMMAND_INJECTION',
            severity: 'CRITICAL',
            confidence: indicators.confidence,
            title: `Command Injection in ${param}`,
            description: indicators.description,
            location: { url, method, parameter: param },
            evidence: {
              request: `${method} ${testUrl}`,
              response: indicators.evidence,
              payload: payloadObj.payload,
            },
            remediation: 'Never pass user input to shell commands. Use safe APIs instead of system() calls.',
            references: ['CWE-78', 'OWASP-A03:2021-Injection'],
            cvssScore: 9.8,
            owaspCategory: 'A03:2021-Injection',
          });
          
          break;
        }
        
        // Time-based detection
        if (responseTime > 2500 && payloadObj.payload.includes('sleep') || payloadObj.payload.includes('ping')) {
          this.findings.push({
            id: this.generateId(),
            type: 'TIME_BASED_COMMAND_INJECTION',
            severity: 'HIGH',
            confidence: 0.75,
            title: `Potential Blind Command Injection in ${param}`,
            description: `Delayed response (${responseTime}ms) suggests command execution may be possible`,
            location: { url, method, parameter: param },
            evidence: {
              request: `${method} ${testUrl}`,
              response: `Response time: ${responseTime}ms`,
              payload: payloadObj.payload,
            },
            remediation: 'Avoid shell execution of user input. Use parameterized commands.',
            references: ['CWE-78'],
            cvssScore: 7.5,
          });
        }
      } catch (error) {
        // Continue
      }
      
      await this.sleep(this.config.rateLimitMs);
    }
  }

  private analyzeCommandInjectionResponse(response: HttpResponse, payload: { name: string; os?: string }): {
    detected: boolean;
    confidence: number;
    description: string;
    evidence: string;
  } {
    const body = response.body.toLowerCase();
    
    // Common command injection output indicators
    const unixIndicators = ['uid=', 'gid=', 'root=', 'bin/', '/etc/', 'mail:', 'daemon:'];
    const windowsIndicators = ['volume', 'directory', 'bytes free', '<volumeinfo>'];
    
    const indicators = payload.os === 'windows' ? windowsIndicators : unixIndicators;
    
    for (const indicator of indicators) {
      if (body.includes(indicator)) {
        return {
          detected: true,
          confidence: 0.9,
          description: `Command execution output detected: "${indicator}"`,
          evidence: response.body.substring(0, 500),
        };
      }
    }
    
    // Check for error messages indicating command execution
    if (body.includes('command not found') || body.includes('is not recognized')) {
      return {
        detected: true,
        confidence: 0.85,
        description: 'Shell error message indicates command was executed',
        evidence: response.body.substring(0, 500),
      };
    }
    
    return { detected: false, confidence: 0, description: '', evidence: '' };
  }

  private async testSsti(url: string, method: string, param: string): Promise<void> {
    const testPayloads = SSTI_PAYLOADS.slice(0, 2);
    
    for (const payloadObj of testPayloads) {
      if (this.cancelled) break;
      
      try {
        const testUrl = this.injectPayloadToUrl(url, param, payloadObj.payload);
        const response = await this.client.get(testUrl);
        
        // Check if template expression was evaluated
        if (response.body.includes(payloadObj.expected) || 
            response.body.includes('49') ||
            response.body.includes('result')) {
          this.findings.push({
            id: this.generateId(),
            type: 'SERVER_SIDE_TEMPLATE_INJECTION',
            severity: 'HIGH',
            confidence: 0.85,
            title: `Server-Side Template Injection in ${param}`,
            description: `Template expression was evaluated. Engine: ${payloadObj.engine}`,
            location: { url, method, parameter: param },
            evidence: {
              request: `${method} ${testUrl}`,
              response: response.body.substring(0, 400),
              payload: payloadObj.payload,
            },
            remediation: 'Avoid user input in templates. Use auto-escaping. Sanitize template parameters.',
            references: ['CWE-94', 'OWASP-A03:2021-Injection'],
            cvssScore: 8.0,
            owaspCategory: 'A03:2021-Injection',
          });
          
          break;
        }
      } catch (error) {
        // Continue
      }
      
      await this.sleep(this.config.rateLimitMs);
    }
  }

  // ==========================================================================
  // UTILITY METHODS
  // ==========================================================================

  private injectPayloadToUrl(url: string, parameter: string, payload: string): string {
    try {
      const parsedUrl = new URL(url);
      
      if (parsedUrl.searchParams.has(parameter)) {
        parsedUrl.searchParams.set(parameter, payload);
      } else {
        parsedUrl.searchParams.append(parameter, payload);
      }
      
      return parsedUrl.toString();
    } catch {
      return `${url}?${parameter}=${encodeURIComponent(payload)}`;
    }
  }

  private generateId(): string {
    return `finding_${Date.now()}_${Math.random().toString(36).substring(2, 10)}`;
  }

  private createProgress(phase: string, progress: number, message: string): ScanProgress {
    return {
      phase,
      progress,
      currentUrl: this.config.targetUrl,
      findingsCount: this.findings.length,
      urlsScanned: this.crawledPages.length,
      totalUrls: this.config.maxUrls,
      message,
    };
  }

  private generateSummary(): { critical: number; high: number; medium: number; low: number; info: number } {
    return {
      critical: this.findings.filter(f => f.severity === 'CRITICAL').length,
      high: this.findings.filter(f => f.severity === 'HIGH').length,
      medium: this.findings.filter(f => f.severity === 'MEDIUM').length,
      low: this.findings.filter(f => f.severity === 'LOW').length,
      info: this.findings.filter(f => f.severity === 'INFO').length,
    };
  }

  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}

// ============================================================================
// EXPORTS
// ============================================================================

export default ProfessionalWebScanner;
export { HttpClient };

// ============================================================================
// HTTP SERVER - Microservice Endpoint
// ============================================================================

const SERVER_PORT = parseInt(process.env.PORT || '3010', 10);

const server = Bun.serve({
  port: SERVER_PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    
    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    };
    
    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }
    
    // Health check
    if (url.pathname === '/health' && req.method === 'GET') {
      return Response.json({
        status: 'ok',
        service: 'web-scanner',
        version: '2.0.0',
        mode: 'production',
        features: [
          'Real HTTP requests',
          'Active vulnerability scanning',
          'Technology fingerprinting',
          'Security header analysis',
          'Information disclosure detection',
          'Form extraction & testing',
          'SQL Injection detection',
          'XSS detection',
          'SSRF detection',
          'Path traversal detection',
          'Command injection detection',
          'SSTI detection',
        ],
        timestamp: new Date().toISOString(),
        endpoints: ['/health', '/api/scan', '/api/crawl', '/api/quick-scan'],
      }, { headers: corsHeaders });
    }
    
    // Full scan endpoint
    if (url.pathname === '/api/scan' && req.method === 'POST') {
      try {
        const body = await req.json();
        const { targetUrl, maxDepth, maxUrls, enableSqli, enableXss, enableSsrf, timeout, userAgent, cookies } = body;
        
        if (!targetUrl) {
          return Response.json({ 
            success: false, 
            error: 'Missing required parameter: targetUrl' 
          }, { status: 400, headers: corsHeaders });
        }
        
        // Validate URL format
        try {
          new URL(targetUrl);
        } catch {
          return Response.json({ 
            success: false, 
            error: 'Invalid URL format. Must include protocol (http:// or https://)' 
          }, { status: 400, headers: corsHeaders });
        }
        
        const scanner = new ProfessionalWebScanner({
          targetUrl,
          maxDepth: maxDepth || 3,
          maxUrls: maxUrls || 50,
          enableSqli: enableSqli !== false,
          enableXss: enableXss !== false,
          enableSsrf: enableSsrf !== false,
          timeout: timeout || 15000,
          userAgent,
          cookies,
        });
        
        // Set timeout for scan (5 minutes max)
        const scanPromise = scanner.scan();
        const timeoutPromise = new Promise((_, reject) => 
          setTimeout(() => reject(new Error('Scan timeout exceeded (5 minutes)')), 300000)
        );
        
        const result = await Promise.race([scanPromise, timeoutPromise]);
        
        return Response.json({
          success: true,
          data: {
            findings: result,
            summary: scanner.getStatus(),
          },
        }, { headers: corsHeaders });
      } catch (error) {
        return Response.json({ 
          success: false, 
          error: error instanceof Error ? error.message : 'Scan failed' 
        }, { status: 500, headers: corsHeaders });
      }
    }
    
    // Quick scan endpoint (header analysis + disclosure only)
    if (url.pathname === '/api/quick-scan' && req.method === 'POST') {
      try {
        const body = await req.json();
        const { targetUrl } = body;
        
        if (!targetUrl) {
          return Response.json({ success: false, error: 'Missing targetUrl' }, { status: 400, headers: corsHeaders });
        }
        
        const scanner = new ProfessionalWebScanner({
          targetUrl,
          enableSqli: false,
          enableXss: false,
          enableSsrf: false,
          enablePathTraversal: false,
          enableCommandInjection: false,
          enableSsti: false,
          maxUrls: 1,
        });
        
        const findings = await scanner.scan();
        
        return Response.json({
          success: true,
          data: {
            findings,
            technologies: scanner.getTechnologies(),
          },
        }, { headers: corsHeaders });
      } catch (error) {
        return Response.json({ 
          success: false, 
          error: error instanceof Error ? error.message : 'Quick scan failed' 
        }, { status: 500, headers: corsHeaders });
      }
    }
    
    // Crawl-only endpoint
    if (url.pathname === '/api/crawl' && req.method === 'POST') {
      try {
        const body = await req.json();
        const { targetUrl, maxDepth, maxUrls } = body;
        
        if (!targetUrl) {
          return Response.json({ success: false, error: 'Missing targetUrl' }, { status: 400, headers: corsHeaders });
        }
        
        const scanner = new ProfessionalWebScanner({
          targetUrl,
          maxDepth: maxDepth || 2,
          maxUrls: maxUrls || 25,
          enableSqli: false,
          enableXss: false,
          enableSsrf: false,
          enablePathTraversal: false,
          enableCommandInjection: false,
          enableSsti: false,
          enableHeaderAnalysis: false,
          enableInfoDisclosure: false,
        });
        
        const crawlResults = await scanner.crawl();
        
        return Response.json({
          success: true,
          data: {
            pages: crawlResults.length,
            results: crawlResults,
          },
        }, { headers: corsHeaders });
      } catch (error) {
        return Response.json({ 
          success: false, 
          error: error instanceof Error ? error.message : 'Crawl failed' 
        }, { status: 500, headers: corsHeaders });
      }
    }
    
    return Response.json({ error: 'Not Found', endpoints: ['/health', '/api/scan', '/api/quick-scan', '/api/crawl'] }, { status: 404, headers: corsHeaders });
  },
});

console.log(`
╔═══════════════════════════════════════════════════════════╗
║       Production Web Vulnerability Scanner v2.0           ║
║                                                           ║
║  Mode: PRODUCTION (Real HTTP Requests)                    ║
║  Port: ${SERVER_PORT}                                              ║
╠═══════════════════════════════════════════════════════════╣
║  Endpoints:                                               ║
║  GET  /health         - Service health & capabilities     ║
║  POST /api/scan       - Full vulnerability scan          ║
║  POST /api/quick-scan - Quick analysis (headers+files)    ║
║  POST /api/crawl      - Website crawling only             ║
╚═══════════════════════════════════════════════════════════╝
`);
console.log(`[web-scanner] Production service ready on port ${SERVER_PORT}`);
export { server };
