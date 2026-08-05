/**
 * Information Disclosure Scanner
 * Enterprise Security Audit Platform - Professional Security Tool
 * 
 * This module provides comprehensive information disclosure detection including:
 * - Version control exposure (.git, .svn, .hg, .bzr)
 * - Environment & configuration file exposure
 * - Backup file detection
 * - IDE/Editor file detection
 * - Log file detection
 * - API documentation discovery
 * - Debug/development endpoint detection
 * - Well-known directory analysis
 * - Common misconfiguration detection
 * - Source code exposure detection
 * 
 * @author Enterprise Security Audit Platform
 * @version 1.0.0
 * @port 3049
 */

import { serve } from "bun";

// ============================================================================
// Types & Interfaces
// ============================================================================

/** Risk levels for vulnerability classification */
type RiskLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

/** Category of sensitive path */
type PathCategory =
  | "version_control"
  | "environment"
  | "backup"
  | "ide_editor"
  | "log_file"
  | "api_documentation"
  | "debug_endpoint"
  | "well_known"
  | "misconfiguration"
  | "source_code"
  | "sensitive_data";

/** Sensitive path definition */
interface SensitivePath {
  path: string;
  category: PathCategory;
  description: string;
  riskLevel: RiskLevel;
  methods?: string[]; // HTTP methods to test (default: GET)
}

/** Scan result for a single path */
interface PathScanResult {
  path: string;
  category: PathCategory;
  description: string;
  found: boolean;
  statusCode: number;
  contentLength: number;
  responseTime: number;
  contentType: string;
  riskLevel: RiskLevel;
  evidence?: string; // Snippet of response body
  headers?: Record<string, string>;
}

/** robots.txt parsed entry */
interface RobotsEntry {
  userAgent: string;
  disallowed: string[];
  allowed: string[];
}

/** sitemap.xml parsed URL */
interface SitemapUrl {
  loc: string;
  lastmod?: string;
  changefreq?: string;
  priority?: number;
}

/** Comment finding in HTML */
interface CommentFinding {
  type: "potential_secret" | "sensitive_info" | "debug_info" | "api_key" | "credential" | "other";
  content: string;
  lineNumber?: number;
  riskLevel: RiskLevel;
}

/** Complete scan results */
interface DisclosureScanResult {
  targetUrl: string;
  scanTimestamp: string;
  scanDuration: number;
  overallRiskLevel: RiskLevel;
  summary: ScanSummary;
  findings: PathScanResult[];
  categorizedResults: CategorizedResults;
  specialAnalysis: SpecialAnalysis;
}

/** Scan summary statistics */
interface ScanSummary {
  totalPathsScanned: number;
  findingsCount: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  infoFindings: number;
  categoriesScanned: string[];
  scanRate: number; // requests per second
}

/** Results grouped by category */
interface CategorizedResults {
  versionControl: PathScanResult[];
  environment: PathScanResult[];
  backup: PathScanResult[];
  ideEditor: PathScanResult[];
  logFile: PathScanResult[];
  apiDocumentation: PathScanResult[];
  debugEndpoint: PathScanResult[];
  wellKnown: PathScanResult[];
  misconfiguration: PathScanResult[];
  sourceCode: PathScanResult[];
  sensitiveData: PathScanResult[];
}

/** Special analysis results */
interface SpecialAnalysis {
  robotsTxt?: {
    found: boolean;
    entries: RobotsEntry[];
    interestingPaths: string[];
    findings: CommentFinding[];
  };
  sitemapXml?: {
    found: boolean;
    urls: SitemapUrl[];
    count: number;
  };
  htmlComments?: {
    analyzed: boolean;
    findings: CommentFinding[];
    totalCount: number;
  };
  corsHeaders?: Record<string, string>;
  securityHeaders?: SecurityHeaderAnalysis;
  serverInfo?: ServerInfoAnalysis;
}

/** Security header analysis */
interface SecurityHeaderAnalysis {
  headers: Record<string, { present: boolean; value?: string; recommendation: string }>;
  score: number; // 0-100
  missingCritical: string[];
  missingRecommended: string[];
}

/** Server info analysis */
interface ServerInfoAnalysis {
  serverHeader?: string;
  poweredBy?: string;
  technologies: string[];
  potentialVersions: string[];
  risks: string[];
}

// ============================================================================
// Constants
// ============================================================================

const PORT = 3049;

/** Default request timeout in milliseconds */
const DEFAULT_TIMEOUT = 10000;

/** Maximum concurrent requests */
const MAX_CONCURRENT = 20;

/** Response size threshold for considering as "found" */
const MIN_CONTENT_LENGTH = 0;

/** Content length threshold that might indicate sensitive data disclosure */
const LARGE_RESPONSE_THRESHOLD = 10000;

/**
 * Comprehensive list of sensitive paths to check (200+ entries)
 * Organized by category for efficient scanning
 */
const SENSITIVE_PATHS: SensitivePath[] = [
  // ==========================================================================
  // Version Control Exposure
  // ==========================================================================
  // Git
  { path: "/.git/HEAD", category: "version_control", description: "Git HEAD reference", riskLevel: "CRITICAL" },
  { path: "/.git/config", category: "version_control", description: "Git configuration file", riskLevel: "CRITICAL" },
  { path: "/.git/index", category: "version_control", description: "Git index file", riskLevel: "CRITICAL" },
  { path: "/.git/description", category: "version_control", description: "Git description file", riskLevel: "HIGH" },
  { path: "/.git/info/exclude", category: "version_control", description: "Git exclude patterns", riskLevel: "MEDIUM" },
  { path: "/.git/logs/HEAD", category: "version_control", description: "Git reflog", riskLevel: "CRITICAL" },
  { path: "/.git/refs/heads/master", category: "version_control", description: "Git master branch ref", riskLevel: "CRITICAL" },
  { path: "/.git/refs/heads/main", category: "version_control", description: "Git main branch ref", riskLevel: "CRITICAL" },
  { path: "/.git/packed-refs", category: "version_control", description: "Git packed refs", riskLevel: "CRITICAL" },
  { path: "/.git/COMMIT_EDITMSG", category: "version_control", description: "Git commit message", riskLevel: "HIGH" },
  { path: "/.git/FETCH_HEAD", category: "version_control", description: "Git fetch head", riskLevel: "MEDIUM" },
  { path: "/.git/MERGE_HEAD", category: "version_control", description: "Git merge head", riskLevel: "MEDIUM" },
  { path: "/.git/hooks/pre-commit", category: "version_control", description: "Git hook script", riskLevel: "MEDIUM" },
  { path: "/.git/hooks/post-commit", category: "version_control", description: "Git hook script", riskLevel: "MEDIUM" },
  { path: "/.gitignore", category: "version_control", description: "Git ignore rules", riskLevel: "LOW" },

  // SVN
  { path: "/.svn/entries", category: "version_control", description: "SVN entries file", riskLevel: "CRITICAL" },
  { path: "/.svn/wc.db", category: "version_control", description: "SVN working copy database", riskLevel: "CRITICAL" },
  { path: "/.svn/format", category: "version_control", description: "SVN format version", riskLevel: "MEDIUM" },
  { path: "/.svn/all-wcprops", category: "version_control", description: "SVN properties", riskLevel: "HIGH" },
  { path: "/.svn/dir-prop-base", category: "version_control", description: "SVN dir props", riskLevel: "MEDIUM" },
  { path: "/.svn/dir-entries", category: "version_control", description: "SVN dir entries", riskLevel: "HIGH" },
  { path: "/.svn/pristine/", category: "version_control", description: "SVN pristine files", riskLevel: "CRITICAL" },
  { path: "/.svn/text-base/", category: "version_control", description: "SVN text base files", riskLevel: "CRITICAL" },
  { path: "/.svn/tmp/", category: "version_control", description: "SVN temp directory", riskLevel: "MEDIUM" },

  // Mercurial (Hg)
  { path: "/.hg/.hgignore", category: "version_control", description: "Mercurial ignore patterns", riskLevel: "MEDIUM" },
  { path: "/.hg/hgrc", category: "version_control", description: "Mercurial config", riskLevel: "CRITICAL" },
  { path: "/.hg/branch", category: "version_control", description: "Mercurial branch name", riskLevel: "LOW" },
  { path: "/.hg/store/", category: "version_control", description: "Mercurial store", riskLevel: "CRITICAL" },
  { path: "/.hg/00manifest.i", category: "version_control", description: "Mercurial manifest", riskLevel: "CRITICAL" },
  { path: "/.hg/requires", category: "version_control", description: "Mercurial requirements", riskLevel: "MEDIUM" },
  { path: "/.hg/cache/", category: "version_control", description: "Mercurial cache", riskLevel: "MEDIUM" },
  { path: "/.hg/dirstate", category: "version_control", description: "Mercurial dirstate", riskLevel: "HIGH" },

  // Bazaar (Bzr)
  { path: "/.bzr/checkout/format", category: "version_control", description: "Bazaar format", riskLevel: "MEDIUM" },
  { path: "/.bzr/branch/branch.conf", category: "version_control", description: "Bazaar config", riskLevel: "HIGH" },
  { path: "/.bzr/branch-format", category: "version_control", description: "Bazaar branch format", riskLevel: "LOW" },
  { path: "/.bzr/repository", category: "version_control", description: "Bazaar repository", riskLevel: "CRITICAL" },

  // ==========================================================================
  // Environment & Configuration Files
  // ==========================================================================
  // Environment files
  { path: "/.env", category: "environment", description: "Environment variables file", riskLevel: "CRITICAL" },
  { path: "/.env.local", category: "environment", description: "Local environment file", riskLevel: "CRITICAL" },
  { path: "/.env.development", category: "environment", description: "Development environment", riskLevel: "CRITICAL" },
  { path: "/.env.development.local", category: "environment", description: "Local dev environment", riskLevel: "CRITICAL" },
  { path: "/.env.production", category: "environment", description: "Production environment", riskLevel: "CRITICAL" },
  { path: "/.env.production.local", category: "environment", description: "Local prod environment", riskLevel: "CRITICAL" },
  { path: "/.env.test", category: "environment", description: "Test environment", riskLevel: "HIGH" },
  { path: "/.env.staging", category: "environment", description: "Staging environment", riskLevel: "CRITICAL" },
  { path: "/.env.backup", category: "environment", description: "Environment backup", riskLevel: "CRITICAL" },
  { path: "/.env.old", category: "environment", description: "Old environment file", riskLevel: "HIGH" },
  { path: "/.env.sample", category: "environment", description: "Environment sample/template", riskLevel: "MEDIUM" },
  { path: "/.env.example", category: "environment", description: "Environment example", riskLevel: "MEDIUM" },
  { path: "/.env.dist", category: "environment", description: "Distribution environment", riskLevel: "MEDIUM" },
  { path: "/.bash_history", category: "environment", description: "Bash history file", riskLevel: "CRITICAL" },
  { path: "/.sh_history", category: "environment", description: "Shell history file", riskLevel: "CRITICAL" },
  { path: "/.history", category: "environment", description: "History file", riskLevel: "HIGH" },

  // Web server config
  { path: "/.htaccess", category: "environment", description: "Apache config file", riskLevel: "HIGH" },
  { path: "/.htpasswd", category: "environment", description: "Apache password file", riskLevel: "CRITICAL" },
  { path: "/.htgroup", category: "environment", description: "Apache group file", riskLevel: "HIGH" },
  { path: "/web.config", category: "environment", description: "IIS web config", riskLevel: "CRITICAL" },
  { path: "/Web.config", category: "environment", description: "IIS web config (capitalized)", riskLevel: "CRITICAL" },
  { path: "/web.config.bak", category: "environment", description: "IIS web config backup", riskLevel: "CRITICAL" },
  { path: "/php.ini", category: "environment", description: "PHP configuration", riskLevel: "HIGH" },
  { path: "/php.ini.php", category: "environment", description: "PHP config (exploit)", riskLevel: "CRITICAL" },
  { path: "/php.ini.txt", category: "environment", description: "PHP config (text)", riskLevel: "HIGH" },

  // Application configs
  { path: "/config.php", category: "environment", description: "PHP config file", riskLevel: "CRITICAL" },
  { path: "/config.yml", category: "environment", description: "YAML config file", riskLevel: "CRITICAL" },
  { path: "/config.yaml", category: "environment", description: "YAML config file", riskLevel: "CRITICAL" },
  { path: "/config.json", category: "environment", description: "JSON config file", riskLevel: "CRITICAL" },
  { path: "/config.xml", category: "environment", description: "XML config file", riskLevel: "CRITICAL" },
  { path: "/config.ini", category: "environment", description: "INI config file", riskLevel: "CRITICAL" },
  { path: "/config.inc", category: "environment", description: "Include config file", riskLevel: "CRITICAL" },
  { path: "/config.inc.php", category: "environment", description: "PHP include config", riskLevel: "CRITICAL" },
  { path: "/conf/config.php", category: "environment", description: "Config in conf dir", riskLevel: "CRITICAL" },
  { path: "/etc/config.php", category: "environment", description: "Config in etc dir", riskLevel: "CRITICAL" },
  { path: "/settings.py", category: "environment", description: "Python settings", riskLevel: "CRITICAL" },
  { path: "/settings.json", category: "environment", description: "JSON settings", riskLevel: "CRITICAL" },
  { path: "/settings.yml", category: "environment", description: "YAML settings", riskLevel: "CRITICAL" },
  { path: "/localsettings.py", category: "environment", description: "Django local settings", riskLevel: "CRITICAL" },
  { path: "/application.yml", category: "environment", description: "Spring Boot config", riskLevel: "CRITICAL" },
  { path: "/application.yaml", category: "environment", description: "Spring Boot config", riskLevel: "CRITICAL" },
  { path: "/application.properties", category: "environment", description: "Spring properties", riskLevel: "CRITICAL" },
  { path: "/bootstrap.yml", category: "environment", description: "Spring Bootstrap config", riskLevel: "CRITICAL" },
  { path: "/bootstrap.properties", category: "environment", description: "Spring Bootstrap props", riskLevel: "CRITICAL" },
  { path: "/app.config", category: "environment", description: ".NET app config", riskLevel: "CRITICAL" },
  { path: "/App.config", category: "environment", description: ".NET app config", riskLevel: "CRITICAL" },
  { path: "/connectionStrings.config", category: "environment", description: "Connection strings", riskLevel: "CRITICAL" },
  { path: "/database.yml", category: "environment", description: "Database config", riskLevel: "CRITICAL" },
  { path: "/database.yaml", category: "environment", description: "Database config", riskLevel: "CRITICAL" },
  { path: "/db.php", category: "environment", description: "Database connection PHP", riskLevel: "CRITICAL" },
  { path: "/db.sql", category: "environment", description: "SQL database dump", riskLevel: "CRITICAL" },

  // CMS-specific configs
  { path: "/wp-config.php", category: "environment", description: "WordPress config", riskLevel: "CRITICAL" },
  { path: "/wp-config.php.bak", category: "environment", description: "WordPress config backup", riskLevel: "CRITICAL" },
  { path: "/wp-config.php.backup", category: "environment", description: "WordPress config backup", riskLevel: "CRITICAL" },
  { path: "/wp-config.php.old", category: "environment", description: "WordPress config old", riskLevel: "CRITICAL" },
  { path: "/wp-config.php~", category: "environment", description: "WordPress config temp", riskLevel: "CRITICAL" },
  { path: "/wp-config.save", category: "environment", description: "WordPress config save", riskLevel: "CRITICAL" },
  { path: "/wp-config.php.orig", category: "environment", description: "WordPress config orig", riskLevel: "CRITICAL" },
  { path: "/wp-config.php.copy", category: "environment", description: "WordPress config copy", riskLevel: "CRITICAL" },
  { path: "/wp-config-sample.php", category: "environment", description: "WordPress sample config", riskLevel: "MEDIUM" },
  { path: "/configuration.php", category: "environment", description: "Joomla config", riskLevel: "CRITICAL" },
  { path: "/configuration.php.bak", category: "environment", description: "Joomla config backup", riskLevel: "CRITICAL" },
  { path: "/configuration.php.old", category: "environment", description: "Joomla config old", riskLevel: "CRITICAL" },
  { path: "/configuration.php~", category: "environment", description: "Joomla config temp", riskLevel: "CRITICAL" },
  { path: "/local.xml", category: "environment", description: "Magento local config", riskLevel: "CRITICAL" },
  { path: "/local.xml.bak", category: "environment", description: "Magento config backup", riskLevel: "CRITICAL" },
  { path: "/app/etc/local.xml", category: "environment", description: "Magento local xml", riskLevel: "CRITICAL" },
  { path: "/app/etc/env.php", category: "environment", description: "Magento env config", riskLevel: "CRITICAL" },
  { path: "/includes/config.php", category: "environment", description: "vBulletin config", riskLevel: "CRITICAL" },
  { path: "/core/config.php", category: "environment", description: "CMS core config", riskLevel: "CRITICAL" },
  { path: "/sites/default/settings.php", category: "environment", description: "Drupal settings", riskLevel: "CRITICAL" },
  { path: "/typo3conf/LocalConfiguration.php", category: "environment", description: "TYPO3 config", riskLevel: "CRITICAL" },
  { path: "/conf/_config.php", category: "environment", description: "SilverStripe config", riskLevel: "CRITICAL" },
  { path: "/admin/config.php", category: "environment", description: "Generic admin config", riskLevel: "CRITICAL" },

  // ==========================================================================
  // Backup Files
  // ==========================================================================
  // Generic backup extensions on common files
  { path: "/index.html.bak", category: "backup", description: "Index backup", riskLevel: "MEDIUM" },
  { path: "/index.php.bak", category: "backup", description: "PHP index backup", riskLevel: "HIGH" },
  { path: "/index.asp.bak", category: "backup", description: "ASP index backup", riskLevel: "HIGH" },
  { path: "/index.aspx.bak", category: "backup", description: "ASPX index backup", riskLevel: "HIGH" },
  { path: "/index.jsp.bak", category: "backup", description: "JSP index backup", riskLevel: "HIGH" },
  { path: "/default.bak", category: "backup", description: "Default page backup", riskLevel: "MEDIUM" },
  { path: "/default.html.bak", category: "backup", description: "Default HTML backup", riskLevel: "MEDIUM" },
  { path: "/home.bak", category: "backup", description: "Home backup", riskLevel: "MEDIUM" },
  { path: "/main.bak", category: "backup", description: "Main backup", riskLevel: "MEDIUM" },
  { path: "/app.bak", category: "backup", description: "App backup", riskLevel: "HIGH" },
  { path: "/backup", category: "backup", description: "Backup directory", riskLevel: "HIGH" },
  { path: "/backup/", category: "backup", description: "Backup directory", riskLevel: "HIGH" },
  { path: "/backups", category: "backup", description: "Backups directory", riskLevel: "HIGH" },
  { path: "/backups/", category: "backup", description: "Backups directory", riskLevel: "HIGH" },
  
  // Database backups
  { path: "/db_backup.sql", category: "backup", description: "Database backup SQL", riskLevel: "CRITICAL" },
  { path: "/database.sql", category: "backup", description: "Database dump", riskLevel: "CRITICAL" },
  { path: "/dump.sql", category: "backup", description: "SQL dump", riskLevel: "CRITICAL" },
  { path: "/backup.sql", category: "backup", description: "SQL backup", riskLevel: "CRITICAL" },
  { path: "/data.sql", category: "backup", description: "Data SQL", riskLevel: "CRITICAL" },
  { path: "/mysql.sql", category: "backup", description: "MySQL dump", riskLevel: "CRITICAL" },
  { path: "/backup.sql.gz", category: "backup", description: "Compressed SQL backup", riskLevel: "CRITICAL" },
  { path: "/backup.sql.zip", category: "backup", description: "Zipped SQL backup", riskLevel: "CRITICAL" },
  { path: "/backup.sql.bz2", category: "backup", description: "BZ2 SQL backup", riskLevel: "CRITICAL" },
  { path: "/backup.tar.gz", category: "backup", description: "Tarball backup", riskLevel: "CRITICAL" },
  { path: "/backup.zip", category: "backup", description: "Zip backup", riskLevel: "CRITICAL" },
  { path: "/backup.rar", category: "backup", description: "RAR backup", riskLevel: "CRITICAL" },
  { path: "/backup.7z", category: "backup", description: "7-Zip backup", riskLevel: "CRITICAL" },
  { path: "/www.zip", category: "backup", description: "WWW zip backup", riskLevel: "CRITICAL" },
  { path: "/wwwroot.zip", category: "backup", description: "WWW root zip", riskLevel: "CRITICAL" },
  { path: "/site.tar.gz", category: "backup", description: "Site tarball", riskLevel: "CRITICAL" },
  { path: "/archive.tar.gz", category: "backup", description: "Archive tarball", riskLevel: "CRITICAL" },
  { path: "/1.zip", category: "backup", description: "Named archive", riskLevel: "HIGH" },
  { path: "/web.zip", category: "backup", description: "Web archive", riskLevel: "CRITICAL" },
  { path: "/source.zip", category: "backup", description: "Source archive", riskLevel: "CRITICAL" },
  { path: "/code.zip", category: "backup", description: "Code archive", riskLevel: "CRITICAL" },
  { path: "/files.zip", category: "backup", description: "Files archive", riskLevel: "HIGH" },

  // Old/save/copy extensions
  { path: "/index.html.old", category: "backup", description: "Old index", riskLevel: "MEDIUM" },
  { path: "/index.php.old", category: "backup", description: "Old PHP index", riskLevel: "HIGH" },
  { path: "/index.html.save", category: "backup", description: "Saved index", riskLevel: "MEDIUM" },
  { path: "/index.php.save", category: "backup", description: "Saved PHP index", riskLevel: "HIGH" },
  { path: "/index.html.orig", category: "backup", description: "Original index", riskLevel: "MEDIUM" },
  { path: "/index.php.orig", category: "backup", description: "Original PHP index", riskLevel: "HIGH" },
  { path: "/index.html.copy", category: "backup", description: "Copied index", riskLevel: "MEDIUM" },
  { path: "/index.php.copy", category: "backup", description: "Copied PHP index", riskLevel: "HIGH" },
  { path: "/index.html~", category: "backup", description: "Temp index", riskLevel: "MEDIUM" },
  { path: "/index.php~", category: "backup", description: "Temp PHP index", riskLevel: "HIGH" },
  { path: "/config.php.old", category: "backup", description: "Old config", riskLevel: "CRITICAL" },
  { path: "/config.php.save", category: "backup", description: "Saved config", riskLevel: "CRITICAL" },
  { path: "/config.php.orig", category: "backup", description: "Original config", riskLevel: "CRITICAL" },
  { path: "/config.php.copy", category: "backup", description: "Copied config", riskLevel: "CRITICAL" },
  { path: "/config.php~", category: "backup", description: "Temp config", riskLevel: "CRITICAL" },
  { path: "/config.php.new", category: "backup", description: "New config", riskLevel: "CRITICAL" },
  { path: "/global.asax.bak", category: "backup", description: "ASP.NET global backup", riskLevel: "HIGH" },
  { path: "/global.asax.old", category: "backup", description: "Old ASP.NET global", riskLevel: "HIGH" },
  { path: "/global.asax~", category: "backup", description: "Temp ASP.NET global", riskLevel: "HIGH" },
  { path: "/Global.asax.bak", category: "backup", description: "ASP.NET Global backup", riskLevel: "HIGH" },
  { path: "/Global.asax.orig", category: "backup", description: "Original Global.asax", riskLevel: "HIGH" },
  { path: "/Web.config.old", category: "backup", description: "Old Web.config", riskLevel: "CRITICAL" },
  { path: "/Web.config~", category: "backup", description: "Temp Web.config", riskLevel: "CRITICAL" },
  { path: "/Web.config.save", category: "backup", description: "Saved Web.config", riskLevel: "CRITICAL" },

  // ==========================================================================
  // IDE / Editor Files
  // ==========================================================================
  { path: "/.DS_Store", category: "ide_editor", description: "macOS DS_Store", riskLevel: "LOW" },
  { path: "/.DS_Store?", category: "ide_editor", description: "macOS DS_Store variant", riskLevel: "LOW" },
  { path: "/._.DS_Store", category: "ide_editor", description: "macOS resource fork", riskLevel: "LOW" },
  { path: "/.project", category: "ide_editor", description: "Eclipse project file", riskLevel: "MEDIUM" },
  { path: "/.classpath", category: "ide_editor", description: "Eclipse classpath", riskLevel: "MEDIUM" },
  { path: "/.settings/", category: "ide_editor", description: "Eclipse settings", riskLevel: "MEDIUM" },
  { path: "/.idea/", category: "ide_editor", description: "IntelliJ IDEA config", riskLevel: "MEDIUM" },
  { path: "/.idea/workspace.xml", category: "ide_editor", description: "IntelliJ workspace", riskLevel: "MEDIUM" },
  { path: "/.vscode/", category: "ide_editor", description: "VS Code config", riskLevel: "LOW" },
  { path: "/.vscode/settings.json", category: "ide_editor", description: "VS Code settings", riskLevel: "MEDIUM" },
  { path: "/.vs/", category: "ide_editor", description: "Visual Studio config", riskLevel: "MEDIUM" },
  { path: "/.vs/config/", category: "ide_editor", description: "Visual Studio config", riskLevel: "MEDIUM" },
  { path: "/.editorconfig", category: "ide_editor", description: "Editor config", riskLevel: "INFO" },
  { path: "/.vimrc", category: "ide_editor", description: "Vim config", riskLevel: "LOW" },
  { path: "/.viminfo", category: "ide_editor", description: "Vim history", riskLevel: "MEDIUM" },
  { path: "/.swp", category: "ide_editor", description: "Vim swap file", riskLevel: "MEDIUM" },
  { path: "/.swo", category: "ide_editor", description: "Vim swap old", riskLevel: "MEDIUM" },
  { path: "/.swn", category: "ide_editor", description: "Vim swap new", riskLevel: "MEDIUM" },
  { path: "/index.swp", category: "ide_editor", description: "Vim swap for index", riskLevel: "MEDIUM" },
  { path: "/index.swo", category: "ide_editor", description: "Vim swap old for index", riskLevel: "MEDIUM" },
  { path: "/config.swp", category: "ide_editor", description: "Vim swap for config", riskLevel: "HIGH" },
  { path: "/config.swo", category: "ide_editor", description: "Vim swap old for config", riskLevel: "HIGH" },
  { path: "/#", category: "ide_editor", description: "Vim temp pattern", riskLevel: "MEDIUM" },
  { path: "/#index.php#", category: "ide_editor", description: "Vim edit temp", riskLevel: "MEDIUM" },
  { path: "/#config.php#", category: "ide_editor", description: "Vim config temp", riskLevel: "HIGH" },
  { path: "/index.php~", category: "ide_editor", description: "Emacs/nano temp", riskLevel: "MEDIUM" },
  { path: "/config.php~", category: "ide_editor", description: "Emacs config temp", riskLevel: "HIGH" },
  { path: "/Thumbs.db", category: "ide_editor", description: "Windows thumbnail cache", riskLevel: "LOW" },
  { path: "/thumbs.db", category: "ide_editor", description: "Windows thumbnail cache", riskLevel: "LOW" },
  { path: "/Desktop.ini", category: "ide_editor", description: "Windows desktop ini", riskLevel: "LOW" },
  { path: "/desktop.ini", category: "ide_editor", description: "Windows desktop ini", riskLevel: "LOW" },
  { path: "/~", category: "ide_editor", description: "Backup file pattern", riskLevel: "MEDIUM" },
  { path: "/.cache/", category: "ide_editor", description: "Cache directory", riskLevel: "MEDIUM" },
  { path: "/.tmp/", category: "ide_editor", description: "Temp directory", riskLevel: "MEDIUM" },
  { path: "/.temp/", category: "ide_editor", description: "Temp directory", riskLevel: "MEDIUM" },
  { path: "/.bak/", category: "ide_editor", description: "Backup directory", riskLevel: "HIGH" },
  { path: "/.log/", category: "ide_editor", description: "Log directory", riskLevel: "MEDIUM" },

  // ==========================================================================
  // Log Files
  // ==========================================================================
  { path: "/access.log", category: "log_file", description: "Access log", riskLevel: "MEDIUM" },
  { path: "/error.log", category: "log_file", description: "Error log", riskLevel: "HIGH" },
  { path: "/debug.log", category: "log_file", description: "Debug log", riskLevel: "HIGH" },
  { path: "/app.log", category: "log_file", description: "Application log", riskLevel: "MEDIUM" },
  { path: "/application.log", category: "log_file", description: "Application log", riskLevel: "MEDIUM" },
  { path: "/server.log", category: "log_file", description: "Server log", riskLevel: "MEDIUM" },
  { path: "/system.log", category: "log_file", description: "System log", riskLevel: "MEDIUM" },
  { path: "/apache/logs/access.log", category: "log_file", description: "Apache access log", riskLevel: "MEDIUM" },
  { path: "/apache/logs/error.log", category: "log_file", description: "Apache error log", riskLevel: "HIGH" },
  { path: "/logs/access.log", category: "log_file", description: "Access log in logs", riskLevel: "MEDIUM" },
  { path: "/logs/error.log", category: "log_file", description: "Error log in logs", riskLevel: "HIGH" },
  { path: "/logs/debug.log", category: "log_file", description: "Debug log in logs", riskLevel: "HIGH" },
  { path: "/logs/app.log", category: "log_file", description: "App log in logs", riskLevel: "MEDIUM" },
  { path: "/logs/application.log", category: "log_file", description: "App log in logs", riskLevel: "MEDIUM" },
  { path: "/var/log/apache2/access.log", category: "log_file", description: "Apache access log var", riskLevel: "MEDIUM" },
  { path: "/var/log/apache2/error.log", category: "log_file", description: "Apache error log var", riskLevel: "HIGH" },
  { path: "/var/log/nginx/access.log", category: "log_file", description: "Nginx access log", riskLevel: "MEDIUM" },
  { path: "/var/log/nginx/error.log", category: "log_file", description: "Nginx error log", riskLevel: "HIGH" },
  { path: "/nginx/logs/access.log", category: "log_file", description: "Nginx access log alt", riskLevel: "MEDIUM" },
  { path: "/nginx/logs/error.log", category: "log_file", description: "Nginx error log alt", riskLevel: "HIGH" },
  { path: "/php_errors.log", category: "log_file", description: "PHP errors log", riskLevel: "HIGH" },
  { path: "/php_error.log", category: "log_file", description: "PHP error log", riskLevel: "HIGH" },
  { path: "/errors.log", category: "log_file", description: "Errors log", riskLevel: "HIGH" },
  { path: "/mail.log", category: "log_file", description: "Mail log", riskLevel: "MEDIUM" },
  { path: "/mail.err", category: "log_file", description: "Mail errors", riskLevel: "MEDIUM" },
  { path: "/cron.log", category: "log_file", description: "Cron log", riskLevel: "MEDIUM" },
  { path: "/auth.log", category: "log_file", description: "Auth log", riskLevel: "HIGH" },
  { path: "/audit.log", category: "log_file", description: "Audit log", riskLevel: "HIGH" },
  { path: "/security.log", category: "log_file", description: "Security log", riskLevel: "HIGH" },
  { path: "/syslog", category: "log_file", description: "System log", riskLevel: "MEDIUM" },
  { path: "/messages", category: "log_file", description: "System messages", riskLevel: "MEDIUM" },
  { path: "/messages.log", category: "log_file", description: "Messages log", riskLevel: "MEDIUM" },
  { path: "/laravel.log", category: "log_file", description: "Laravel log", riskLevel: "HIGH" },
  { path: "/storage/logs/laravel.log", category: "log_file", description: "Laravel storage log", riskLevel: "HIGH" },
  { path: "/rails_log/production.log", category: "log_file", description: "Rails production log", riskLevel: "HIGH" },
  { path: "/log/production.log", category: "log_file", description: "Production log", riskLevel: "HIGH" },
  { path: "/log/development.log", category: "log_file", description: "Dev log", riskLevel: "MEDIUM" },
  { path: "/logs/sql.log", category: "log_file", description: "SQL query log", riskLevel: "CRITICAL" },
  { path: "/logs/query.log", category: "log_file", description: "Query log", riskLevel: "CRITICAL" },

  // ==========================================================================
  // API Documentation
  // ==========================================================================
  { path: "/swagger.json", category: "api_documentation", description: "Swagger/OpenAPI spec", riskLevel: "LOW" },
  { path: "/swagger.yaml", category: "api_documentation", description: "Swagger YAML spec", riskLevel: "LOW" },
  { path: "/swagger-ui.html", category: "api_documentation", description: "Swagger UI", riskLevel: "LOW" },
  { path: "/swagger-ui/", category: "api_documentation", description: "Swagger UI dir", riskLevel: "LOW" },
  { path: "/swagger/index.html", category: "api_documentation", description: "Swagger index", riskLevel: "LOW" },
  { path: "/api-docs", category: "api_documentation", description: "API docs endpoint", riskLevel: "LOW" },
  { path: "/api-docs/", category: "api_documentation", description: "API docs dir", riskLevel: "LOW" },
  { path: "/api/docs", category: "api_documentation", description: "API docs alt", riskLevel: "LOW" },
  { path: "/api/docs/", category: "api_documentation", description: "API docs alt dir", riskLevel: "LOW" },
  { path: "/rest/api-docs", category: "api_documentation", description: "REST API docs", riskLevel: "LOW" },
  { path: "/graphql", category: "api_documentation", description: "GraphQL endpoint", riskLevel: "MEDIUM" },
  { path: "/graphql/", category: "api_documentation", description: "GraphQL dir", riskLevel: "MEDIUM" },
  { path: "/graphiql", category: "api_documentation", description: "GraphiQL IDE", riskLevel: "MEDIUM" },
  { path: "/graphiql/", category: "api_documentation", description: "GraphiQL dir", riskLevel: "MEDIUM" },
  { path: "/openapi.json", category: "api_documentation", description: "OpenAPI spec", riskLevel: "LOW" },
  { path: "/openapi.yaml", category: "api_documentation", description: "OpenAPI YAML", riskLevel: "LOW" },
  { path: "/openapi/", category: "api_documentation", description: "OpenAPI dir", riskLevel: "LOW" },
  { path: "/redoc", category: "api_documentation", description: "ReDoc viewer", riskLevel: "LOW" },
  { path: "/redoc/", category: "api_documentation", description: "ReDoc dir", riskLevel: "LOW" },
  { path: "/swagger/v1/swagger.json", category: "api_documentation", description: "Swagger v1 spec", riskLevel: "LOW" },
  { path: "/swagger/v2/swagger.json", category: "api_documentation", description: "Swagger v2 spec", riskLevel: "LOW" },
  { path: "/api/swagger.yaml", category: "api_documentation", description: "API Swagger YAML", riskLevel: "LOW" },
  { path: "/api/swagger.json", category: "api_documentation", description: "API Swagger JSON", riskLevel: "LOW" },
  { path: "/v1/api-docs", category: "api_documentation", description: "v1 API docs", riskLevel: "LOW" },
  { path: "/v2/api-docs", category: "api_documentation", description: "v2 API docs", riskLevel: "LOW" },
  { path: "/v3/api-docs", category: "api_documentation", description: "v3 API docs", riskLevel: "LOW" },
  { path: "/docs/api", category: "api_documentation", description: "Docs API", riskLevel: "LOW" },
  { path: "/docs/api/", category: "api_documentation", description: "Docs API dir", riskLevel: "LOW" },
  { path: "/raml.raml", category: "api_documentation", description: "RAML spec", riskLevel: "LOW" },
  { path: "/api.raml", category: "api_documentation", description: "API RAML spec", riskLevel: "LOW" },
  { path: "/api-blueprint.apib", category: "api_documentation", description: "API Blueprint", riskLevel: "LOW" },
  { path: "/asyncapi.json", category: "api_documentation", description: "AsyncAPI spec", riskLevel: "LOW" },

  // ==========================================================================
  // Debug / Development Endpoints
  // ==========================================================================
  { path: "/debug", category: "debug_endpoint", description: "Debug endpoint", riskLevel: "HIGH" },
  { path: "/debug/", category: "debug_endpoint", description: "Debug directory", riskLevel: "HIGH" },
  { path: "/debug/pprof/", category: "debug_endpoint", description: "Go pprof profiler", riskLevel: "HIGH" },
  { path: "/debug/pprof/cmdline", category: "debug_endpoint", description: "pprof cmdline", riskLevel: "HIGH" },
  { path: "/debug/pprof/profile", category: "debug_endpoint", description: "pprof profile", riskLevel: "HIGH" },
  { path: "/debug/pprof/trace", category: "debug_endpoint", description: "pprof trace", riskLevel: "HIGH" },
  { path: "/debug/pprof/symbol", category: "debug_endpoint", description: "pprof symbol", riskLevel: "MEDIUM" },
  { path: "/debug/vars", category: "debug_endpoint", description: "Debug vars", riskLevel: "HIGH" },
  { path: "/test", category: "debug_endpoint", description: "Test endpoint", riskLevel: "MEDIUM" },
  { path: "/test/", category: "debug_endpoint", description: "Test directory", riskLevel: "MEDIUM" },
  { path: "/testing", category: "debug_endpoint", description: "Testing endpoint", riskLevel: "MEDIUM" },
  { path: "/testing/", category: "debug_endpoint", description: "Testing directory", riskLevel: "MEDIUM" },
  { path: "/staging", category: "debug_endpoint", description: "Staging endpoint", riskLevel: "MEDIUM" },
  { path: "/staging/", category: "debug_endpoint", description: "Staging directory", riskLevel: "MEDIUM" },
  { path: "/dev", category: "debug_endpoint", description: "Dev endpoint", riskLevel: "HIGH" },
  { path: "/dev/", category: "debug_endpoint", description: "Dev directory", riskLevel: "HIGH" },
  { path: "/console", category: "debug_endpoint", description: "Console endpoint", riskLevel: "CRITICAL" },
  { path: "/console/", category: "debug_endpoint", description: "Console directory", riskLevel: "CRITICAL" },
  { path: "/phpinfo.php", category: "debug_endpoint", description: "PHP info page", riskLevel: "HIGH" },
  { path: "/phpinfo.php4", category: "debug_endpoint", description: "PHP info variant", riskLevel: "HIGH" },
  { path: "/phpinfo.php5", category: "debug_endpoint", description: "PHP info variant", riskLevel: "HIGH" },
  { path: "/server-status", category: "debug_endpoint", description: "Apache status", riskLevel: "MEDIUM" },
  { path: "/server-info", category: "debug_endpoint", description: "Apache info", riskLevel: "HIGH" },
  { path: "/server-status/", category: "debug_endpoint", description: "Apache status dir", riskLevel: "MEDIUM" },
  { path: "/actuator", category: "debug_endpoint", description: "Spring Boot actuator", riskLevel: "HIGH" },
  { path: "/actuator/", category: "debug_endpoint", description: "Spring actuator dir", riskLevel: "HIGH" },
  { path: "/actuator/health", category: "debug_endpoint", description: "Actuator health", riskLevel: "LOW" },
  { path: "/actuator/info", category: "debug_endpoint", description: "Actuator info", riskLevel: "MEDIUM" },
  { path: "/actuator/env", category: "debug_endpoint", description: "Actuator env (CRITICAL)", riskLevel: "CRITICAL" },
  { path: "/actuator/configprops", category: "debug_endpoint", description: "Actuator config props", riskLevel: "CRITICAL" },
  { path: "/actuator/mappings", category: "debug_endpoint", description: "Actuator mappings", riskLevel: "HIGH" },
  { path: "/actuator/beans", category: "debug_endpoint", description: "Actuator beans", riskLevel: "HIGH" },
  { path: "/actuator/conditions", category: "debug_endpoint", description: "Actuator conditions", riskLevel: "MEDIUM" },
  { path: "/actuator/httptrace", category: "debug_endpoint", description: "Actuator httptrace", riskLevel: "HIGH" },
  { path: "/actuator/threaddump", category: "debug_endpoint", description: "Actuator threaddump", riskLevel: "MEDIUM" },
  { path: "/actuator/heapdump", category: "debug_endpoint", description: "Actuator heapdump", riskLevel: "CRITICAL" },
  { path: "/actuator/prometheus", category: "debug_endpoint", description: "Actuator prometheus", riskLevel: "MEDIUM" },
  { path: "/env", category: "debug_endpoint", description: "Rails dev env", riskLevel: "CRITICAL" },
  { path: "/rails/info", category: "debug_endpoint", description: "Rails info", riskLevel: "HIGH" },
  { path: "/rails/info/properties", category: "debug_endpoint", description: "Rails properties", riskLevel: "CRITICAL" },
  { path: "/rails/info/routes", category: "debug_endpoint", description: "Rails routes", riskLevel: "HIGH" },
  { path: "/rails/info/show", category: "debug_endpoint", description: "Rails show", riskLevel: "HIGH" },
  { path: "/__gravity/", category: "debug_endpoint", description: "Gravity debug", riskLevel: "HIGH" },
  { path: "/_profiler/phpinfo", category: "debug_endpoint", description: "Symfony profiler", riskLevel: "HIGH" },
  { path: "/_wdt/", category: "debug_endpoint", description: "Symfony web toolbar", riskLevel: "MEDIUM" },
  { path: "/WEB-INF/web.xml", category: "debug_endpoint", description: "Java WEB-INF", riskLevel: "HIGH" },
  { path: "/WEB-INF/", category: "debug_endpoint", description: "Java WEB-INF dir", riskLevel: "HIGH" },
  { path: "/cgi-bin/test-cgi", category: "debug_endpoint", description: "CGI test", riskLevel: "MEDIUM" },
  { path: "/cgi-bin/printenv", category: "debug_endpoint", description: "CGI printenv", riskLevel: "HIGH" },
  { path: "/elmah.axd", category: "debug_endpoint", description: "ELMAH error handler", riskLevel: "HIGH" },
  { path: "/trace.axd", category: "debug_endpoint", description: "ASP.NET trace", riskLevel: "HIGH" },
  { path: "/glimpse.axd", category: "debug_endpoint", description: "Glimpse debugger", riskLevel: "HIGH" },

  // ==========================================================================
  // Well-Known Directory
  // ==========================================================================
  { path: "/.well-known/security.txt", category: "well_known", description: "Security contact info", riskLevel: "INFO" },
  { path: "/.well-known/security.txt.sig", category: "well_known", description: "Security txt signature", riskLevel: "INFO" },
  { path: "/.well-known/change-password", category: "well_known", description: "Change password link", riskLevel: "LOW" },
  { path: "/.well-known/apple-app-site-association", category: "well_known", description: "Apple app association", riskLevel: "INFO" },
  { path: "/.well-known/assetlinks.json", category: "well_known", description: "Android asset links", riskLevel: "INFO" },
  { path: "/.well-known/microsoft-appconfig", category: "well_known", description: "Microsoft app config", riskLevel: "INFO" },
  { path: "/.well-known/robots.txt", category: "well_known", description: "Robots in well-known", riskLevel: "LOW" },
  { path: "/.well-known/pki-validation/", category: "well_known", description: "SSL validation", riskLevel: "INFO" },
  { path: "/.well-known/acme-challenge/", category: "well_known", description: "ACME challenge", riskLevel: "INFO" },
  { path: "/.well-known/", category: "well_known", description: "Well-known directory", riskLevel: "LOW" },

  // ==========================================================================
  // Common Misconfigurations
  // ==========================================================================
  { path: "/robots.txt", category: "misconfiguration", description: "Robots exclusion", riskLevel: "LOW" },
  { path: "/sitemap.xml", category: "misconfiguration", description: "Sitemap XML", riskLevel: "LOW" },
  { path: "/sitemap.xml.gz", category: "misconfiguration", description: "Compressed sitemap", riskLevel: "LOW" },
  { path: "/sitemap_index.xml", category: "misconfiguration", description: "Sitemap index", riskLevel: "LOW" },
  { path: "/crossdomain.xml", category: "misconfiguration", description: "Flash cross-domain policy", riskLevel: "MEDIUM" },
  { path: "/clientaccesspolicy.xml", category: "misconfiguration", description: "Silverlight policy", riskLevel: "MEDIUM" },
  { path: "/favicon.ico", category: "misconfiguration", description: "Favicon (fingerprint)", riskLevel: "INFO" },
  { path: "/favicon.png", category: "misconfiguration", description: "Favicon PNG", riskLevel: "INFO" },
  { path: "/license.txt", category: "misconfiguration", description: "License file", riskLevel: "INFO" },
  { path: "/LICENSE", category: "misconfiguration", description: "License file uppercase", riskLevel: "INFO" },
  { path: "/README.md", category: "misconfiguration", description: "README markdown", riskLevel: "INFO" },
  { path: "/readme.txt", category: "misconfiguration", description: "README text", riskLevel: "INFO" },
  { path: "/CHANGELOG.md", category: "misconfiguration", description: "Changelog", riskLevel: "INFO" },
  { path: "/composer.json", category: "misconfiguration", description: "Composer dependencies", riskLevel: "MEDIUM" },
  { path: "/composer.lock", category: "misconfiguration", description: "Composer lock", riskLevel: "MEDIUM" },
  { path: "/package.json", category: "misconfiguration", description: "NPM package", riskLevel: "MEDIUM" },
  { path: "/package-lock.json", category: "misconfiguration", description: "NPM lock", riskLevel: "MEDIUM" },
  { path: "/yarn.lock", category: "misconfiguration", description: "Yarn lock", riskLevel: "MEDIUM" },
  { path: "/Gemfile", category: "misconfiguration", description: "Ruby Gemfile", riskLevel: "MEDIUM" },
  { path: "/Gemfile.lock", category: "misconfiguration", description: "Ruby Gemfile lock", riskLevel: "MEDIUM" },
  { path: "/requirements.txt", category: "misconfiguration", description: "Python requirements", riskLevel: "MEDIUM" },
  { path: "/Pipfile", category: "misconfiguration", description: "Python Pipfile", riskLevel: "MEDIUM" },
  { path: "/Pipfile.lock", category: "misconfiguration", description: "Python Pipfile lock", riskLevel: "MEDIUM" },
  { path: "/pom.xml", category: "misconfiguration", description: "Maven POM", riskLevel: "MEDIUM" },
  { path: "/build.gradle", category: "misconfiguration", description: "Gradle build", riskLevel: "MEDIUM" },
  { path: "/Makefile", category: "misconfiguration", description: "Makefile", riskLevel: "LOW" },
  { path: "/Dockerfile", category: "misconfiguration", description: "Docker file", riskLevel: "MEDIUM" },
  { path: "/docker-compose.yml", category: "misconfiguration", description: "Docker compose", riskLevel: "MEDIUM" },
  { path: "/docker-compose.yaml", category: "misconfiguration", description: "Docker compose yaml", riskLevel: "MEDIUM" },
  { path: "/.dockerignore", category: "misconfiguration", description: "Docker ignore", riskLevel: "INFO" },
  { path: "/.gitignore", category: "misconfiguration", description: "Git ignore", riskLevel: "LOW" },
  { path: "/.npmignore", category: "misconfiguration", description: "NPM ignore", riskLevel: "INFO" },
  { path: "/.babelrc", category: "misconfiguration", description: "Babel config", riskLevel: "LOW" },
  { path: "/.eslintrc", category: "misconfiguration", description: "ESLint config", riskLevel: "LOW" },
  { path: "/.prettierrc", category: "misconfiguration", description: "Prettier config", riskLevel: "LOW" },
  { path: "/tsconfig.json", category: "misconfiguration", description: "TypeScript config", riskLevel: "LOW" },
  { path: "/.terraform", category: "misconfiguration", description: "Terraform config", riskLevel: "MEDIUM" },
  { path: "/.ansible", category: "misconfiguration", description: "Ansible config", riskLevel: "MEDIUM" },
  { path: "/jenkins", category: "misconfiguration", description: "Jenkins endpoint", riskLevel: "HIGH" },
  { path: "/jenkins/", category: "misconfiguration", description: "Jenkins directory", riskLevel: "HIGH" },

  // ==========================================================================
  // Source Code Exposure
  // ==========================================================================
  { path: "/Web.config.[0-9]", category: "source_code", description: "Web.config numbered backup", riskLevel: "CRITICAL" },
  { path: "/src/", category: "source_code", description: "Source code directory", riskLevel: "HIGH" },
  { path: "/source/", category: "source_code", description: "Source directory", riskLevel: "HIGH" },
  { path: "/code/", category: "source_code", description: "Code directory", riskLevel: "HIGH" },
  { path: "/download/source.zip", category: "source_code", description: "Source download", riskLevel: "CRITICAL" },
  { path: "/download/code.zip", category: "source_code", description: "Code download", riskLevel: "CRITICAL" },
  { path: "/public_html/", category: "source_code", description: "Public HTML dir", riskLevel: "MEDIUM" },
  { path: "/httpdocs/", category: "source_code", description: "HTTP docs dir", riskLevel: "MEDIUM" },
  { path: "/httpsdocs/", category: "source_code", description: "HTTPS docs dir", riskLevel: "MEDIUM" },
  { path: "/www/", category: "source_code", description: "WWW directory", riskLevel: "MEDIUM" },
  { path: "/wwwroot/", category: "source_code", description: "WWW root dir", riskLevel: "MEDIUM" },
  { path: "/htdocs/", category: "source_code", description: "HTDocs dir", riskLevel: "MEDIUM" },
];

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Generate a timestamp string for logging
 * @returns ISO formatted timestamp
 */
function getTimestamp(): string {
  return new Date().toISOString();
}

/**
 * Truncate a string for display purposes
 * @param str String to truncate
 * @param maxLength Maximum length
 * @returns Truncated string
 */
function truncate(str: string, maxLength: number = 200): string {
  if (!str) return "";
  return str.length > maxLength ? str.substring(0, maxLength) + "..." : str;
}

/**
 * Determine if a status code indicates a found resource
 * @param statusCode HTTP status code
 * @returns True if resource likely exists
 */
function isFoundStatus(statusCode: number): boolean {
  return statusCode >= 200 && statusCode < 400 && statusCode !== 204 && statusCode !== 304;
}

/**
 * Get risk level order for comparison
 * @param level Risk level
 * @returns Numeric priority (higher = more severe)
 */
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

/**
 * Compare two risk levels and return the higher one
 * @param level1 First risk level
 * @param level2 Second risk level
 * @returns Higher risk level
 */
function maxRisk(level1: RiskLevel, level2: RiskLevel): RiskLevel {
  return getRiskOrder(level1) >= getRiskOrder(level2) ? level1 : level2;
}

// ============================================================================
// HTTP Request Functions
// ============================================================================

/**
 * Make an HTTP request and return detailed response
 * @param url Target URL
 * @param method HTTP method
 * @param timeout Request timeout
 * @returns Detailed response object
 */
async function makeRequest(
  url: string,
  method: string = "GET",
  timeout: number = DEFAULT_TIMEOUT
): Promise<{
  status: number;
  headers: Headers;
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
      redirect: "manual",
      headers: {
        "User-Agent": "Mozilla/5.0 (compatible; SecurityScanner/1.0)",
        "Accept": "*/*",
      },
    });

    const elapsed = Date.now() - startTime;
    const body = await response.text();

    // Extract content-length from header or actual body
    const headerLength = parseInt(response.headers.get("content-length") || "0", 10);
    const contentLength = headerLength > 0 ? headerLength : body.length;

    return {
      status: response.status,
      headers: response.headers,
      body,
      time: elapsed,
      contentLength,
    };
  } catch (error) {
    const elapsed = Date.now() - startTime;
    throw error;
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Check a single path for disclosure
 * @param baseUrl Base target URL
 * @param sensitivePath Path definition to check
 * @returns Scan result for this path
 */
async function checkPath(
  baseUrl: string,
  sensitivePath: SensitivePath
): Promise<PathScanResult> {
  try {
    const url = `${baseUrl.replace(/\/+$/, "")}${sensitivePath.path}`;
    const method = (sensitivePath.methods?.[0] || "GET") as "GET" | "OPTIONS" | "HEAD";

    const response = await makeRequest(url, method);

    const found = isFoundStatus(response.status);
    
    // Extract evidence snippet (first 500 chars of body for found items)
    let evidence: string | undefined;
    if (found && response.body.length > 0) {
      evidence = truncate(response.body, 500);
    }

    // Build headers object
    const headers: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      headers[key] = value;
    });

    return {
      path: sensitivePath.path,
      category: sensitivePath.category,
      description: sensitivePath.description,
      found,
      statusCode: response.status,
      contentLength: response.contentLength,
      responseTime: response.time,
      contentType: headers["content-type"] || "unknown",
      riskLevel: found ? sensitivePath.riskLevel : "INFO",
      evidence,
      headers: found ? headers : undefined,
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
      contentType: "error",
      riskLevel: "INFO",
    };
  }
}

/**
 * Run concurrent path checks with rate limiting
 * @param baseUrl Base target URL
 * @param paths Paths to check
 * @param concurrency Max concurrent requests
 * @returns Array of scan results
 */
async function checkPathsConcurrent(
  baseUrl: string,
  paths: SensitivePath[],
  concurrency: number = MAX_CONCURRENT
): Promise<PathScanResult[]> {
  const results: PathScanResult[] = [];

  // Process in batches
  for (let i = 0; i < paths.length; i += concurrency) {
    const batch = paths.slice(i, i + concurrency);
    const batchResults = await Promise.all(
      batch.map(path => checkPath(baseUrl, path))
    );
    results.push(...batchResults);
  }

  return results;
}

// ============================================================================
// Analysis Functions
// ============================================================================

/**
 * Parse robots.txt content
 * @param content robots.txt content
 * @returns Parsed robots.txt entries
 */
function parseRobotsTxt(content: string): RobotsEntry[] {
  const entries: RobotsEntry[] = [];
  let currentEntry: RobotsEntry = { userAgent: "*", disallowed: [], allowed: [] };

  const lines = content.split("\n");
  for (const line of lines) {
    const trimmed = line.trim();
    
    // Skip comments and empty lines
    if (!trimmed || trimmed.startsWith("#")) continue;

    // Parse directives
    const lowerLine = trimmed.toLowerCase();
    if (lowerLine.startsWith("user-agent:")) {
      if (currentEntry.disallowed.length > 0 || currentEntry.allowed.length > 0) {
        entries.push({ ...currentEntry });
      }
      currentEntry = {
        userAgent: trimmed.substring(11).trim(),
        disallowed: [],
        allowed: [],
      };
    } else if (lowerLine.startsWith("disallow:")) {
      const path = trimmed.substring(9).trim();
      if (path) currentEntry.disallowed.push(path);
    } else if (lowerLine.startsWith("allow:")) {
      const path = trimmed.substring(6).trim();
      if (path) currentEntry.allowed.push(path);
    } else if (lowerLine.startsWith("sitemap:")) {
      // Could extract sitemap URLs here
    }
  }

  if (currentEntry.disallowed.length > 0 || currentEntry.allowed.length > 0) {
    entries.push(currentEntry);
  }

  return entries;
}

/**
 * Analyze robots.txt for interesting/disallowed paths
 * @param entries Parsed robots.txt entries
 * @returns Array of interesting paths
 */
function findInterestingRobotsPaths(entries: RobotsEntry[]): string[] {
  const interesting: string[] = [];
  const sensitivePatterns = [
    /admin/i,
    /login/i,
    /password/i,
    /secret/i,
    /private/i,
    /internal/i,
    /backup/i,
    /config/i,
    /debug/i,
    /test/i,
    /staging/i,
    /dev/i,
    /api/i,
    /key/i,
    /token/i,
    /credentials/i,
    /\.env/i,
    /\.git/i,
    /\.svn/i,
  ];

  for (const entry of entries) {
    for (const disallowed of entry.disallowed) {
      if (sensitivePatterns.some(pattern => pattern.test(disallowed))) {
        interesting.push(disallowed);
      }
    }
  }

  return [...new Set(interesting)];
}

/**
 * Find potentially sensitive data in robots.txt comments
 * @param content robots.txt content
 * @returns Array of comment findings
 */
function analyzeRobotsComments(content: string): CommentFinding[] {
  const findings: CommentFinding[] = [];
  const lines = content.split("\n");

  const secretPatterns = [
    { regex: /(password|passwd|pwd)\s*[:=]\s*\S+/i, type: "credential" as const },
    { regex: /(api[_-]?key|apikey)\s*[:=]\s*\S+/i, type: "api_key" as const },
    { regex: /(secret|token)\s*[:=]\s*\S+/i, type: "potential_secret" as const },
    { regex: /(username|user)\s*[:=]\s*\S+/i, type: "sensitive_info" as const },
    { regex: /(host|server|db|database)\s*[:=]\s*\S+/i, type: "sensitive_info" as const },
  ];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim().startsWith("#")) {
      for (const pattern of secretPatterns) {
        if (pattern.regex.test(line)) {
          findings.push({
            type: pattern.type,
            content: line.trim(),
            lineNumber: i + 1,
            riskLevel: pattern.type === "credential" || pattern.type === "api_key" ? "HIGH" : "MEDIUM",
          });
        }
      }
    }
  }

  return findings;
}

/**
 * Parse sitemap.xml content
 * @param content sitemap XML content
 * @returns Array of sitemap URLs
 */
function parseSitemapXml(content: string): SitemapUrl[] {
  const urls: SitemapUrl[] = [];

  // Simple regex-based parsing (for production, use proper XML parser)
  const urlRegex = /<url>[\s\S]*?<loc>([^<]+)<\/loc>([\s\S]*?)<\/url>/gi;
  let match;

  while ((match = urlRegex.exec(content)) !== null) {
    const urlContent = match[2];
    urls.push({
      loc: match[1],
      lastmod: urlContent.match(/<lastmod>([^<]+)<\/lastmod>/)?.[1],
      changefreq: urlContent.match(/<changefreq>([^<]+)<\/changefreq>/)?.[1],
      priority: parseFloat(urlContent.match(/<priority>([\d.]+)<\/priority>/)?.[1] || "0"),
    });
  }

  // Also handle sitemap index format
  const sitemapIndexRegex = /<sitemap>[\s\S]*?<loc>([^<]+)<\/loc><\/sitemap>/gi;
  while ((match = sitemapIndexRegex.exec(content)) !== null) {
    urls.push({
      loc: match[1],
    });
  }

  return urls;
}

/**
 * Analyze HTML comments for sensitive data
 * @param html HTML content
 * @returns Array of comment findings
 */
function analyzeHtmlComments(html: string): CommentFinding[] {
  const findings: CommentFinding[] = [];
  const commentRegex = /<!--([\s\S]*?)-->/gi;
  let match;
  let lineNumber = 1;

  // Count lines before each comment
  const linesBeforeMatch = html.split("\n");

  while ((match = commentRegex.exec(html)) !== null) {
    const commentText = match[1].trim();
    if (!commentText) continue;

    // Calculate approximate line number
    const position = match.index;
    let lineNum = 1;
    let charCount = 0;
    for (let i = 0; i < linesBeforeMatch.length && charCount < position; i++) {
      charCount += linesBeforeMatch[i].length + 1;
      lineNum = i + 1;
    }

    // Patterns to detect
    const patterns = [
      { regex: /(password|passwd|pwd)\s*[:=]\s*\S+/i, type: "credential" as const, risk: "CRITICAL" as RiskLevel },
      { regex: /(api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*\S+/i, type: "api_key" as const, risk: "CRITICAL" as RiskLevel },
      { regex: /(secret|token|auth)\s*[:=]\s*\S+/i, type: "potential_secret" as const, risk: "HIGH" as RiskLevel },
      { regex: /(todo|fixme|hack|xxx|bug)/i, type: "debug_info" as const, risk: "LOW" as RiskLevel },
      { regex: /(localhost|127\.0\.0\.1|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)/i, type: "debug_info" as const, risk: "MEDIUM" as RiskLevel },
      { regex: /(admin|root|test@(?!example))/i, type: "sensitive_info" as const, risk: "MEDIUM" as RiskLevel },
      { regex: /\/\/\s*(debug|temp|remove|delete)/i, type: "debug_info" as const, risk: "LOW" as RiskLevel },
    ];

    for (const pattern of patterns) {
      if (pattern.regex.test(commentText)) {
        findings.push({
          type: pattern.type,
          content: truncate(commentText, 300),
          lineNumber: lineNum,
          riskLevel: pattern.risk,
        });
        break; // Only add once per comment
      }
    }
  }

  return findings;
}

/**
 * Analyze security headers from response
 * @param headers Response headers
 * @returns Security header analysis
 */
function analyzeSecurityHeaders(headers: Record<string, string>): SecurityHeaderAnalysis {
  const criticalHeaders = [
    { name: "Strict-Transport-Security", recommendation: "Add HSTS header to enforce HTTPS" },
    { name: "X-Content-Type-Options", recommendation: "Add X-Content-Type-Options: nosniff" },
    { name: "X-Frame-Options", recommendation: "Add X-Frame-Options to prevent clickjacking" },
  ];

  const recommendedHeaders = [
    { name: "Content-Security-Policy", recommendation: "Implement CSP to prevent XSS" },
    { name: "X-XSS-Protection", recommendation: "Enable XSS filter" },
    { name: "Referrer-Policy", recommendation: "Set Referrer-Policy for privacy" },
    { name: "Permissions-Policy", recommendation: "Restrict browser features with Permissions-Policy" },
    { name: "Cache-Control", recommendation: "Set appropriate Cache-Control headers" },
    { name: "Pragma", recommendation: "Set Pragma: no-cache for sensitive pages" },
  ];

  const headerAnalysis: Record<string, { present: boolean; value?: string; recommendation: string }> = {};

  let score = 100;
  const missingCritical: string[] = [];
  const missingRecommended: string[] = [];

  // Check critical headers
  for (const header of criticalHeaders) {
    const value = headers[header.name.toLowerCase()];
    headerAnalysis[header.name] = {
      present: !!value,
      value: value || undefined,
      recommendation: header.recommendation,
    };
    if (!value) {
      score -= 15;
      missingCritical.push(header.name);
    }
  }

  // Check recommended headers
  for (const header of recommendedHeaders) {
    const value = headers[header.name.toLowerCase()];
    headerAnalysis[header.name] = {
      present: !!value,
      value: value || undefined,
      recommendation: header.recommendation,
    };
    if (!value) {
      score -= 5;
      missingRecommended.push(header.name);
    }
  }

  return {
    headers: headerAnalysis,
    score: Math.max(0, score),
    missingCritical,
    missingRecommended,
  };
}

/**
 * Analyze server information from headers
 * @param headers Response headers
 * @returns Server info analysis
 */
function analyzeServerInfo(headers: Record<string, string>): ServerInfoAnalysis {
  const serverHeader = headers["server"];
  const poweredBy = headers["x-powered-by"];
  const technologies: string[] = [];
  const potentialVersions: string[] = [];
  const risks: string[] = [];

  // Detect technology from Server header
  if (serverHeader) {
    technologies.push(`Server: ${serverHeader}`);
    
    // Try to extract version
    const versionMatch = serverHeader.match(/\/([\d.]+)/);
    if (versionMatch) {
      potentialVersions.push(versionMatch[1]);
      risks.push(`Server version disclosed: ${versionMatch[1]}`);
    }

    // Known servers
    if (/apache/i.test(serverHeader)) technologies.push("Apache");
    if (/nginx/i.test(serverHeader)) technologies.push("Nginx");
    if (/iis/i.test(serverHeader)) technologies.push("IIS");
    if (/cloudflare/i.test(serverHeader)) technologies.push("Cloudflare");
    if (/litespeed/i.test(serverHeader)) technologies.push("LiteSpeed");
  }

  // Detect technology from X-Powered-By
  if (poweredBy) {
    technologies.push(`Powered-By: ${poweredBy}`);
    
    const versionMatch = poweredBy.match(/([\d.]+)/);
    if (versionMatch) {
      potentialVersions.push(versionMatch[1]);
    }

    if (/php/i.test(poweredBy)) technologies.push("PHP");
    if (/asp\.net/i.test(poweredBy)) technologies.push("ASP.NET");
    if (/express/i.test(poweredBy)) technologies.push("Express.js");
  }

  // Additional header-based detection
  if (headers["x-aspnet-version"]) {
    technologies.push(`ASP.NET: ${headers["x-aspnet-version"]}`);
    potentialVersions.push(headers["x-aspnet-version"]);
  }

  if (risks.length === 0 && (serverHeader || poweredBy)) {
    risks.push("Server technology information is disclosed in headers");
  }

  return {
    serverHeader: serverHeader || undefined,
    poweredBy: poweredBy || undefined,
    technologies,
    potentialVersions,
    risks,
  };
}

// ============================================================================
// Main Scan Function
// ============================================================================

/**
 * Perform comprehensive information disclosure scan
 * @param targetUrl Target URL to scan
 * @param options Scan options
 * @returns Complete scan results
 */
async function performDisclosureScan(
  targetUrl: string,
  options: {
    categories?: PathCategory[];
    excludeCategories?: PathCategory[];
    maxConcurrent?: number;
    includeSpecialAnalysis?: boolean;
  } = {}
): Promise<DisclosureScanResult> {
  const startTime = Date.now();
  const {
    categories,
    excludeCategories,
    maxConcurrent = MAX_CONCURRENT,
    includeSpecialAnalysis = true,
  } = options;

  // Normalize URL
  let normalizedUrl = targetUrl;
  if (!normalizedUrl.match(/^https?:\/\//)) {
    normalizedUrl = `http://${normalizedUrl}`;
  }
  normalizedUrl = normalizedUrl.replace(/\/+$/, "");

  // Filter paths by category if specified
  let pathsToCheck = SENSITIVE_PATHS;
  if (categories && categories.length > 0) {
    pathsToCheck = pathsToCheck.filter(p => categories.includes(p.category));
  }
  if (excludeCategories && excludeCategories.length > 0) {
    pathsToCheck = pathsToCheck.filter(p => !excludeCategories.includes(p.category));
  }

  // Run path checks
  const findings = await checkPathsConcurrent(normalizedUrl, pathsToCheck, maxConcurrent);

  // Filter to only found items for main results, but keep all for categorization
  const foundFindings = findings.filter(f => f.found);

  // Categorize results
  const categorizedResults: CategorizedResults = {
    versionControl: foundFindings.filter(f => f.category === "version_control"),
    environment: foundFindings.filter(f => f.category === "environment"),
    backup: foundFindings.filter(f => f.category === "backup"),
    ideEditor: foundFindings.filter(f => f.category === "ide_editor"),
    logFile: foundFindings.filter(f => f.category === "log_file"),
    apiDocumentation: foundFindings.filter(f => f.category === "api_documentation"),
    debugEndpoint: foundFindings.filter(f => f.category === "debug_endpoint"),
    wellKnown: foundFindings.filter(f => f.category === "well_known"),
    misconfiguration: foundFindings.filter(f => f.category === "misconfiguration"),
    sourceCode: foundFindings.filter(f => f.category === "source_code"),
    sensitiveData: foundFindings.filter(f => f.category === "sensitive_data"),
  };

  // Determine overall risk level
  let overallRiskLevel: RiskLevel = "INFO";
  for (const finding of foundFindings) {
    overallRiskLevel = maxRisk(overallRiskLevel, finding.riskLevel);
  }

  // Compile summary
  const summary: ScanSummary = {
    totalPathsScanned: pathsToCheck.length,
    findingsCount: foundFindings.length,
    criticalFindings: foundFindings.filter(f => f.riskLevel === "CRITICAL").length,
    highFindings: foundFindings.filter(f => f.riskLevel === "HIGH").length,
    mediumFindings: foundFindings.filter(f => f.riskLevel === "MEDIUM").length,
    lowFindings: foundFindings.filter(f => f.riskLevel === "LOW").length,
    infoFindings: findings.filter(f => !f.found).length,
    categoriesScanned: [...new Set(pathsToCheck.map(p => p.category))],
    scanRate: Math.round(pathsToCheck.length / ((Date.now() - startTime) / 1000)),
  };

  // Special analysis
  const specialAnalysis: SpecialAnalysis = {};

  if (includeSpecialAnalysis) {
    // Fetch base page for additional analysis
    try {
      const baseResponse = await makeRequest(normalizedUrl);
      
      // Extract headers
      const headers: Record<string, string> = {};
      baseResponse.headers.forEach((value, key) => {
        headers[key] = value;
      });
      specialAnalysis.corsHeaders = headers;
      specialAnalysis.securityHeaderAnalysis = analyzeSecurityHeaders(headers);
      specialAnalysis.serverInfo = analyzeServerInfo(headers);

      // Analyze HTML comments
      if (baseResponse.body && baseResponse.body.includes("<!--")) {
        const commentFindings = analyzeHtmlComments(baseResponse.body);
        specialAnalysis.htmlComments = {
          analyzed: true,
          findings: commentFindings,
          totalCount: (baseResponse.body.match(/<!--/g) || []).length,
        };

        // Update risk based on comment findings
        for (const finding of commentFindings) {
          overallRiskLevel = maxRisk(overallRiskLevel, finding.riskLevel);
          if (finding.riskLevel === "CRITICAL") summary.criticalFindings++;
          else if (finding.riskLevel === "HIGH") summary.highFindings++;
          else if (finding.riskLevel === "MEDIUM") summary.mediumFindings++;
        }
      }
    } catch (error) {
      console.error(`[${getTimestamp()}] Error during special analysis:`, error);
    }

    // Check robots.txt
    try {
      const robotsResponse = await makeRequest(`${normalizedUrl}/robots.txt`);
      if (isFoundStatus(robotsResponse.status) && robotsResponse.body) {
        const entries = parseRobotsTxt(robotsResponse.body);
        const interestingPaths = findInterestingRobotsPaths(entries);
        const commentFindings = analyzeRobotsComments(robotsResponse.body);

        specialAnalysis.robotsTxt = {
          found: true,
          entries,
          interestingPaths,
          findings: commentFindings,
        };

        // Update findings if interesting paths discovered
        if (interestingPaths.length > 0) {
          summary.mediumFindings += interestingPaths.length;
        }
      } else {
        specialAnalysis.robotsTxt = { found: false, entries: [], interestingPaths: [], findings: [] };
      }
    } catch {
      specialAnalysis.robotsTxt = { found: false, entries: [], interestingPaths: [], findings: [] };
    }

    // Check sitemap.xml
    try {
      const sitemapResponse = await makeRequest(`${normalizedUrl}/sitemap.xml`);
      if (isFoundStatus(sitemapResponse.status) && sitemapResponse.body) {
        const urls = parseSitemapXml(sitemapResponse.body);
        specialAnalysis.sitemapXml = {
          found: true,
          urls,
          count: urls.length,
        };
      } else {
        specialAnalysis.sitemapXml = { found: false, urls: [], count: 0 };
      }
    } catch {
      specialAnalysis.sitemapXml = { found: false, urls: [], count: 0 };
    }
  }

  const scanDuration = Date.now() - startTime;

  return {
    targetUrl: normalizedUrl,
    scanTimestamp: getTimestamp(),
    scanDuration,
    overallRiskLevel,
    summary,
    findings: foundFindings,
    categorizedResults,
    specialAnalysis,
  };
}

// ============================================================================
// API Routes Handler
// ============================================================================

/**
 * Handle API requests
 * @param request Incoming request
 * @returns Response object
 */
async function handleRequest(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  // CORS headers
  const corsHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Content-Type": "application/json",
  };

  // Handle preflight
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  try {
    // Health check endpoint
    if (path === "/health" || path === "/") {
      return Response.json({
        success: true,
        data: {
          service: "Information Disclosure Scanner",
          version: "1.0.0",
          status: "healthy",
          timestamp: getTimestamp(),
          port: PORT,
          endpoints: [
            "GET /health - Health check",
            "GET /api/info - Service information",
            "POST /api/scan - Full disclosure scan",
            "POST /api/quick-scan - Quick scan (critical/high only)",
            "POST /api/scan/category - Category-specific scan",
            "GET /api/paths - List all scannable paths",
            "GET /api/categories - List available categories",
          ],
          stats: {
            totalPaths: SENSITIVE_PATHS.length,
            categories: [...new Set(SENSITIVE_PATHS.map(p => p.category))],
          },
        },
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // Service info endpoint
    if (path === "/api/info") {
      return Response.json({
        success: true,
        data: {
          service: "Information Disclosure Scanner",
          version: "1.0.0",
          description: "Comprehensive information disclosure vulnerability scanner",
          capabilities: {
            versionControlDetection: true,
            environmentFileDetection: true,
            backupFileDetection: true,
            ideFileDetection: true,
            logFileDetection: true,
            apiDocDiscovery: true,
            debugEndpointDetection: true,
            wellKnownAnalysis: true,
            misconfigurationDetection: true,
            sourceCodeDetection: true,
            robotsTxtParsing: true,
            sitemapParsing: true,
            htmlCommentAnalysis: true,
            securityHeaderAnalysis: true,
            serverInfoAnalysis: true,
          },
          pathCategories: [...new Set(SENSITIVE_PATHS.map(p => p.category))],
          totalPaths: SENSITIVE_PATHS.length,
        },
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // List all paths endpoint
    if (path === "/api/paths") {
      const categoryFilter = url.searchParams.get("category");

      let paths = SENSITIVE_PATHS;
      if (categoryFilter) {
        paths = paths.filter(p => p.category === categoryFilter);
      }

      return Response.json({
        success: true,
        data: {
          paths: paths.map(p => ({
            path: p.path,
            category: p.category,
            description: p.description,
            riskLevel: p.riskLevel,
          })),
          total: paths.length,
          filteredBy: categoryFilter || "none",
        },
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // List categories endpoint
    if (path === "/api/categories") {
      const categories = [...new Set(SENSITIVE_PATHS.map(p => p.category))];
      const categoryStats = categories.map(cat => ({
        name: cat,
        count: SENSITIVE_PATHS.filter(p => p.category === cat).length,
        criticalCount: SENSITIVE_PATHS.filter(p => p.category === cat && p.riskLevel === "CRITICAL").length,
      }));

      return Response.json({
        success: true,
        data: {
          categories: categoryStats,
          totalCategories: categories.length,
        },
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // Full scan endpoint
    if (path === "/api/scan" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const targetUrl = body.url || body.target;

      if (!targetUrl) {
        return Response.json({
          success: false,
          error: "Missing required parameter: url",
          timestamp: getTimestamp(),
        }, { status: 400, headers: corsHeaders });
      }

      const results = await performDisclosureScan(targetUrl, {
        categories: body.categories,
        excludeCategories: body.excludeCategories,
        maxConcurrent: body.maxConcurrent || MAX_CONCURRENT,
        includeSpecialAnalysis: body.specialAnalysis !== false,
      });

      return Response.json({
        success: true,
        data: results,
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // Quick scan endpoint (only critical/high risk paths)
    if (path === "/api/quick-scan" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const targetUrl = body.url || body.target;

      if (!targetUrl) {
        return Response.json({
          success: false,
          error: "Missing required parameter: url",
          timestamp: getTimestamp(),
        }, { status: 400, headers: corsHeaders });
      }

      // Filter to only CRITICAL and HIGH risk paths
      const criticalHighPaths = SENSITIVE_PATHS.filter(
        p => p.riskLevel === "CRITICAL" || p.riskLevel === "HIGH"
      );

      const results = await performDisclosureScan(targetUrl, {
        maxConcurrent: body.maxConcurrent || MAX_CONCURRENT,
        includeSpecialAnalysis: true,
      });

      // Override to only show critical/high findings
      results.findings = results.findings.filter(
        f => f.riskLevel === "CRITICAL" || f.riskLevel === "HIGH"
      );

      // Recalculate summary
      results.summary.findingsCount = results.findings.length;
      results.summary.criticalFindings = results.findings.filter(f => f.riskLevel === "CRITICAL").length;
      results.summary.highFindings = results.findings.filter(f => f.riskLevel === "HIGH").length;
      results.summary.mediumFindings = 0;
      results.summary.lowFindings = 0;

      return Response.json({
        success: true,
        data: {
          ...results,
          note: "Quick scan - showing only CRITICAL and HIGH severity findings",
        },
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // Category-specific scan endpoint
    if (path === "/api/scan/category" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const targetUrl = body.url || body.target;
      const category = body.category;

      if (!targetUrl) {
        return Response.json({
          success: false,
          error: "Missing required parameter: url",
          timestamp: getTimestamp(),
        }, { status: 400, headers: corsHeaders });
      }

      if (!category) {
        return Response.json({
          success: false,
          error: "Missing required parameter: category",
          availableCategories: [...new Set(SENSITIVE_PATHS.map(p => p.category))],
          timestamp: getTimestamp(),
        }, { status: 400, headers: corsHeaders });
      }

      const validCategories = [...new Set(SENSITIVE_PATHS.map(p => p.category))];
      if (!validCategories.includes(category as PathCategory)) {
        return Response.json({
          success: false,
          error: `Invalid category: ${category}`,
          availableCategories: validCategories,
          timestamp: getTimestamp(),
        }, { status: 400, headers: corsHeaders });
      }

      const results = await performDisclosureScan(targetUrl, {
        categories: [category as PathCategory],
        maxConcurrent: body.maxConcurrent || MAX_CONCURRENT,
        includeSpecialAnalysis: body.specialAnalysis !== false,
      });

      return Response.json({
        success: true,
        data: results,
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // 404 for unknown routes
    return Response.json({
      success: false,
      error: "Endpoint not found",
      availableEndpoints: [
        "GET /health",
        "GET /api/info",
        "POST /api/scan",
        "POST /api/quick-scan",
        "POST /api/scan/category",
        "GET /api/paths",
        "GET /api/categories",
      ],
      timestamp: getTimestamp(),
    }, { status: 404, headers: corsHeaders });

  } catch (error) {
    console.error(`[${getTimestamp()}] Error handling request:`, error);
    return Response.json({
      success: false,
      error: (error as Error).message || "Internal server error",
      timestamp: getTimestamp(),
    }, { status: 500, headers: corsHeaders });
  }
}

// ============================================================================
// Start Server
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════════════╗
║     Information Disclosure Scanner v1.0.0                        ║
║     Enterprise Security Audit Platform                           ║
╠═══════════════════════════════════════════════════════════════════╣
║  Features:                                                       ║
║  • 200+ sensitive path checks                                    ║
║  • 11 path categories                                           ║
║  • Version control exposure detection                            ║
║  • Environment/config file discovery                             ║
║  • Backup file detection                                         ║
║  • IDE/editor file detection                                     ║
║  • Log file discovery                                            ║
║  • API documentation discovery                                   ║
║  • Debug/endpoint detection                                      ║
║  • robots.txt & sitemap.xml parsing                              ║
║  • HTML comment analysis for secrets                             ║
║  • Security header analysis                                      ║
║  • Server information disclosure                                 ║
╠═══════════════════════════════════════════════════════════════════╣
║  Starting server on http://localhost:${PORT}                         ║
╚═══════════════════════════════════════════════════════════════════╝
`);

serve({
  port: PORT,
  fetch: handleRequest,
});

console.log(`[${getTimestamp()}] Information Disclosure Scanner started successfully on port ${PORT}`);
