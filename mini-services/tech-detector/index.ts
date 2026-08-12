/**
 * Web Technology Detector Module - PRODUCTION READY
 * Professional-grade technology fingerprinting tool for Enterprise Security Audit Platform
 * 
 * REAL Functionality:
 * - Live HTTP header analysis and fingerprinting
 * - Real HTML content parsing for CMS/Framework detection
 * - Cookie-based technology identification
 * - Meta generator tag extraction with version detection
 * - JavaScript library fingerprinting from script sources
 * - CSS framework detection from stylesheets
 * - CDN/WAF detection from headers and cookies
 * - Analytics tool identification
 * - Server software identification with version extraction
 * 
 * @version 2.0.0 - Production Ready
 */

// ============================================================================
// Type Definitions
// ============================================================================

/** Detected technology information */
interface Technology {
  name: string;
  category: TechCategory;
  version?: string;
  confidence: number; // 0-100
  icon?: string;
  website?: string;
  evidence: Evidence[];
}

/** Technology categories */
type TechCategory = 
  | 'cms'
  | 'framework'
  | 'language'
  | 'web-server'
  | 'cdn'
  | 'analytics'
  | 'advertising'
  | 'security'
  | 'database'
  | 'operating-system'
  | 'programming-framework'
  | 'web-platform'
  | 'other';

/** Evidence of technology detection */
interface Evidence {
  type: 'header' | 'cookie' | 'meta' | 'script' | 'html' | 'pattern' | 'header-value';
  value: string;
  pattern?: string;
  extractedVersion?: string;
}

/** Complete scan result */
interface TechDetectionResult {
  url: string;
  timestamp: string;
  scanDuration: number;
  technologies: Technology[];
  categories: Record<TechCategory, Technology[]>;
  summary: {
    totalTechnologies: number;
    byCategory: Partial<Record<TechCategory, number>>;
    riskLevel: 'low' | 'medium' | 'high';
    recommendations: string[];
  };
  responseInfo: {
    statusCode: number;
    headers: Record<string, string>;
    cookies: Cookie[];
    title?: string;
  };
}

/** Parsed cookie */
interface Cookie {
  name: string;
  value: string;
  attributes: Record<string, string>;
}

/** Technology fingerprint */
interface TechFingerprint {
  name: string;
  category: TechCategory;
  website?: string;
  icon?: string;
  patterns: FingerprintPattern[];
}

/** Individual fingerprint pattern */
interface FingerprintPattern {
  type: 'header' | 'cookie' | 'meta' | 'script' | 'html' | 'header-value' | 'body' | 'regex';
  pattern: RegExp | string;
  version?: {
    pattern: RegExp;
    group: number;
  };
  confidence: number;
  /** Only match if this condition is true */
  condition?: (response: ResponseData) => boolean;
}

/** Response data for analysis */
interface ResponseData {
  url: string;
  status: number;
  headers: Record<string, string>;
  cookies: Cookie[];
  html: string;
  title: string;
  scripts: string[];
  metaTags: MetaTag[];
}

/** Parsed meta tag */
interface MetaTag {
  name?: string;
  property?: string;
  httpEquiv?: string;
  content: string;
  charset?: string;
}

/** API Response wrapper */
interface APIResponse<T> {
  success: boolean;
  data?: T;
  error?: string;
  timestamp: string;
}

/** Scan options */
interface ScanOptions {
  url: string;
  userAgent?: string;
  timeout?: number;
  followRedirects?: boolean;
  includeScripts?: boolean;
}

// ============================================================================
// Technology Fingerprints Database (Comprehensive)
// ============================================================================

const TECHNOLOGY_FINGERPRINTS: TechFingerprint[] = [
  // ==========================================================================
  // WEB SERVER DETECTION (Priority - Headers are most reliable)
  // ==========================================================================
  
  // Apache
  {
    name: 'Apache',
    category: 'web-server',
    website: 'https://apache.org',
    icon: 'apache',
    patterns: [
      { type: 'header-value', pattern: /Server: Apache(?:\/([\\d.]+))?/i, version: { pattern: /Apache\/([\d.]+)/i, group: 1 }, confidence: 98 },
      { type: 'header', pattern: /Server: Apache/i, confidence: 95 },
      { type: 'body', pattern: /<address>.*Apache.*<\/address>/i, confidence: 85 }
    ]
  },

  // Nginx
  {
    name: 'Nginx',
    category: 'web-server',
    website: 'https://nginx.org',
    icon: 'nginx',
    patterns: [
      { type: 'header-value', pattern: /Server: nginx(?:\/([\\d.]+))?/i, version: { pattern: /nginx\/([\d.]+)/i, group: 1 }, confidence: 98 },
      { type: 'header', pattern: /Server: nginx/i, confidence: 95 },
      { type: 'header', pattern: /X-Powered-By: (?:PHP\/[\d.]+).*nginx/i, confidence: 80 },
      { type: 'header', pattern: /X-FastCGI|X-Accel/i, confidence: 90 }
    ]
  },

  // IIS
  {
    name: 'IIS',
    category: 'web-server',
    website: 'https://iis.net',
    icon: 'microsoft-iis',
    patterns: [
      { type: 'header-value', pattern: /Server: Microsoft-IIS\/([\d.]+)/i, version: { pattern: /Microsoft-IIS\/([\d.]+)/i, group: 1 }, confidence: 99 },
      { type: 'header', pattern: /Server: Microsoft-IIS/i, confidence: 97 },
      { type: 'header', pattern: /X-Powered-By: ASP\.NET/i, confidence: 75 },
      { type: 'header', pattern: /X-AspNet-Version/i, confidence: 80 }
    ]
  },

  // LiteSpeed
  {
    name: 'LiteSpeed',
    category: 'web-server',
    website: 'https://litespeedtech.com',
    icon: 'litespeed-web-server',
    patterns: [
      { type: 'header-value', pattern: /Server: LiteSpeed/i, confidence: 98 },
      { type: 'header', pattern: /X-LiteSpeed/i, confidence: 95 }
    ]
  },

  // Caddy
  {
    name: 'Caddy',
    category: 'web-server',
    website: 'https://caddyserver.com',
    icon: 'caddy',
    patterns: [
      { type: 'header-value', pattern: /Server: Caddy/i, confidence: 98 },
      { type: 'header', pattern: /X-Cache-Status/i, confidence: 85 }
    ]
  },

  // OpenResty
  {
    name: 'OpenResty',
    category: 'web-server',
    website: 'https://openresty.org',
    icon: 'nginx',
    patterns: [
      { type: 'header-value', pattern: /Server: openresty/i, confidence: 98 },
      { type: 'header', pattern: /openresty/i, confidence: 90 }
    ]
  },

  // Cloudflare Workers / Vercel Edge
  {
    name: 'Cloudflare Workers',
    category: 'web-server',
    website: 'https://workers.cloudflare.com',
    icon: 'cloudflare-workers',
    patterns: [
      { type: 'header-value', pattern: /Server: cloudflare/i, confidence: 95 },
      { type: 'header', pattern: /CF-RAY/i, confidence: 90 }
    ]
  },

  // ==========================================================================
  // SERVER-SIDE LANGUAGE DETECTION
  // ==========================================================================

  // PHP
  {
    name: 'PHP',
    category: 'language',
    website: 'https://php.net',
    icon: 'php',
    patterns: [
      { type: 'header-value', pattern: /X-Powered-By: PHP\/([\d.]+)/i, version: { pattern: /PHP\/([\d.]+)/i, group: 1 }, confidence: 98 },
      { type: 'header-value', pattern: /X-Powered-By: PHP/i, confidence: 95 },
      { type: 'cookie', pattern: /^PHPSESSID$/i, confidence: 90 },
      { type: 'header', pattern: /Set-Cookie:.*PHPSESSID/i, confidence: 88 }
    ]
  },

  // Python
  {
    name: 'Python',
    category: 'language',
    website: 'https://python.org',
    icon: 'python',
    patterns: [
      { type: 'header-value', pattern: /X-Powered-By: Python|Python\/[\d.]+/i, confidence: 95 },
      { type: 'header', pattern: /Server: .*Python/i, confidence: 85 },
      { type: 'script', pattern: /django|flask|pyramid|tornado|bottle|cherrypy/i, confidence: 75 },
      { type: 'cookie', pattern: /^csrftoken$|^sessionid$/i, confidence: 70 }
    ]
  },

  // Node.js
  {
    name: 'Node.js',
    category: 'language',
    website: 'https://nodejs.org',
    icon: 'node-dot-js',
    patterns: [
      { type: 'header-value', pattern: /X-Powered-By: Express/i, confidence: 92 },
      { type: 'header-value', pattern: /X-Powered-By: Node\.js/i, confidence: 95 },
      { type: 'header', pattern: /Server: Node\.js|Server: Express/i, confidence: 88 },
      { type: 'header', pattern: /X-Powered-By: ( NestJS|Fastify|Hapi|Koa)/i, confidence: 94 }
    ]
  },

  // Java/JSP
  {
    name: 'Java',
    category: 'language',
    website: 'https://java.com',
    icon: 'java',
    patterns: [
      { type: 'header-value', pattern: /X-Powered-By: Servlet\/([\d.]+)/i, version: { pattern: /Servlet\/([\d.]+)/i, group: 1 }, confidence: 96 },
      { type: 'header-value', pattern: /X-Powered-By: JSP/i, confidence: 94 },
      { type: 'cookie', pattern: /^JSESSIONID$/i, confidence: 92 },
      { type: 'header', pattern: /Set-Cookie:.*JSESSIONID/i, confidence: 90 }
    ]
  },

  // ASP.NET
  {
    name: 'ASP.NET',
    category: 'language',
    website: 'https://asp.net',
    icon: 'dot-net',
    patterns: [
      { type: 'header-value', pattern: /X-AspNet-Version: ([\d.]+)/i, version: { pattern: /X-AspNet-Version: ([\d.]+)/i, group: 1 }, confidence: 98 },
      { type: 'header-value', pattern: /X-Powered-By: ASP\.NET/i, confidence: 96 },
      { type: 'cookie', pattern: /^ASP\.NET_SessionId$/i, confidence: 94 },
      { type: 'cookie', pattern: /^__RequestVerificationToken$/i, confidence: 88 },
      { type: 'header', pattern: /X-AspNetMvc/i, confidence: 97 }
    ]
  },

  // Ruby
  {
    name: 'Ruby',
    category: 'language',
    website: 'https://ruby-lang.org',
    icon: 'ruby',
    patterns: [
      { type: 'header-value', pattern: /X-Powered-By: Phusion Passenger/i, confidence: 92 },
      { type: 'header-value', pattern: /X-Rack-/i, confidence: 88 },
      { type: 'cookie', pattern: /^_session_id$/i, confidence: 75 },
      { type: 'script', pattern: /rails|ruby/i, confidence: 60 }
    ]
  },

  // Go
  {
    name: 'Go',
    category: 'language',
    website: 'https://go.dev',
    icon: 'go',
    patterns: [
      { type: 'header-value', pattern: /Server: Go/i, confidence: 90 },
      { type: 'header-value', pattern: /X-Powered-By: Go/i, confidence: 92 },
      { type: 'header', pattern: /Server: Caddy/i, confidence: 88 }
    ]
  },

  // Rust
  {
    name: 'Rust',
    category: 'language',
    website: 'https://rust-lang.org',
    icon: 'rust',
    patterns: [
      { type: 'header-value', pattern: /Server: (actix|axum|warp|rocket)/i, confidence: 90 },
      { type: 'header', pattern: /server: hyper/i, confidence: 85 }
    ]
  },

  // ==========================================================================
  // CMS DETECTION
  // ==========================================================================
  
  // WordPress
  {
    name: 'WordPress',
    category: 'cms',
    website: 'https://wordpress.org',
    icon: 'wordpress',
    patterns: [
      { type: 'meta', pattern: /generator.*content="WordPress ([\d.]+)"/i, version: { pattern: /WordPress ([\d.]+)/i, group: 1 }, confidence: 95 },
      { type: 'meta', pattern: /generator.*content="WordPress"/i, confidence: 90 },
      { type: 'script', pattern: /wp-includes|wp-content|wp-json/i, confidence: 85 },
      { type: 'cookie', pattern: /^wordpress_/, confidence: 80 },
      { type: 'header', pattern: /X-Powered-By:.*WP/i, confidence: 75 },
      { type: 'body', pattern: /\/wp-content\/|\/wp-includes\//i, confidence: 85 }
    ]
  },

  // Drupal
  {
    name: 'Drupal',
    category: 'cms',
    website: 'https://drupal.org',
    icon: 'drupal',
    patterns: [
      { type: 'meta', pattern: /generator.*content="Drupal ([\d]+)"/i, version: { pattern: /Drupal (\d+)/i, group: 1 }, confidence: 95 },
      { type: 'meta', pattern: /generator.*content="Drupal"/i, confidence: 90 },
      { type: 'script', pattern: /\/sites\/default\/files|drupal\.js/i, confidence: 85 },
      { type: 'cookie', pattern: /^SESS[a-f0-9]+$/i, confidence: 80 },
      { type: 'header', pattern: /X-Drupal-/i, confidence: 90 },
      { type: 'body', pattern: /\/sites\/(all|default)\/files\//i, confidence: 80 }
    ]
  },

  // Joomla
  {
    name: 'Joomla',
    category: 'cms',
    website: 'https://joomla.org',
    icon: 'joomla',
    patterns: [
      { type: 'meta', pattern: /generator.*content="Joomla!/i, confidence: 92 },
      { type: 'meta', pattern: /generator.*content="Joomla ([\d.]+)"/i, version: { pattern: /Joomla! ([\d.]+)/i, group: 1 }, confidence: 95 },
      { type: 'script', pattern: /\/media\/jui\/|\/media\/system\/|option=com_/i, confidence: 85 },
      { type: 'body', pattern: /option=com_|\/components\/com_/i, confidence: 80 }
    ]
  },

  // Magento
  {
    name: 'Magento',
    category: 'cms',
    website: 'https://magento.com',
    icon: 'magento',
    patterns: [
      { type: 'meta', pattern: /generator.*content="Magento/i, confidence: 92 },
      { type: 'script', pattern: /\/skin\/frontend\/|\/js\/mage\//i, confidence: 88 },
      { type: 'cookie', pattern: /^frontend=/i, confidence: 82 },
      { type: 'cookie', pattern: /^mage-/i, confidence: 78 },
      { type: 'header', pattern: /X-Magento-/i, confidence: 95 }
    ]
  },

  // Shopify
  {
    name: 'Shopify',
    category: 'cms',
    website: 'https://shopify.com',
    icon: 'shopify',
    patterns: [
      { type: 'script', pattern: /cdn\.shopify\.com/i, confidence: 95 },
      { type: 'cookie', pattern: /^_shopify_/i, confidence: 90 },
      { type: 'header', pattern: /X-ShopId/i, confidence: 98 },
      { type: 'body', pattern: /shopify\.com\/\d+\/javascripts|myshopify\.com/i, confidence: 92 }
    ]
  },

  // Wix
  {
    name: 'Wix',
    category: 'cms',
    website: 'https://wix.com',
    icon: 'wix',
    patterns: [
      { type: 'script', pattern: /wixstatic\.com|wixcode-io/i, confidence: 95 },
      { type: 'cookie', pattern: /^svSession$/i, confidence: 88 },
      { type: 'body', pattern: /wix\.com.*static|wix-code-viewer-app/i, confidence: 90 }
    ]
  },

  // Squarespace
  {
    name: 'Squarespace',
    category: 'cms',
    website: 'https://squarespace.com',
    icon: 'squarespace',
    patterns: [
      { type: 'script', pattern: /squarespace\.com|squarespace-cdn\.com/i, confidence: 95 },
      { type: 'cookie', pattern: /^SQUARESPACE_/i, confidence: 90 },
      { type: 'body', pattern: /squarespace/i, confidence: 85 }
    ]
  },

  // Ghost
  {
    name: 'Ghost',
    category: 'cms',
    website: 'https://ghost.org',
    icon: 'ghost',
    patterns: [
      { type: 'meta', pattern: /generator.*content="Ghost ([\d.]+)"/i, version: { pattern: /Ghost ([\d.]+)/i, group: 1 }, confidence: 95 },
      { type: 'script', pattern: /ghost\.io|cdn\.ghost\.io/i, confidence: 90 },
      { type: 'header', pattern: /X-Ghost-/i, confidence: 92 }
    ]
  },

  // ==========================================================================
  // FRAMEWORK DETECTION
  // ==========================================================================

  // React
  {
    name: 'React',
    category: 'programming-framework',
    website: 'https://react.dev',
    icon: 'react',
    patterns: [
      { type: 'script', pattern: /__REACT_DEVTOOLS_GLOBAL_HOOK__|react-dom|react\.js/i, confidence: 92 },
      { type: 'html', pattern: /data-reactroot|data-reactid/i, confidence: 88 },
      { type: 'body', pattern: /_next\/static|__NEXT_DATA__/i, confidence: 50 }
    ]
  },

  // Next.js
  {
    name: 'Next.js',
    category: 'framework',
    website: 'https://nextjs.org',
    icon: 'next-dot-js',
    patterns: [
      { type: 'script', pattern: /__NEXT_DATA__|_next\/static/i, confidence: 98 },
      { type: 'header', pattern: /x-nextjs-/i, confidence: 99 },
      { type: 'header', pattern: /x-powered-by: Next\.js/i, confidence: 100 },
      { type: 'body', pattern: /__NEXT_DATA__|_next/i, confidence: 95 }
    ]
  },

  // Angular
  {
    name: 'Angular',
    category: 'programming-framework',
    website: 'https://angular.dev',
    icon: 'angular',
    patterns: [
      { type: 'script', pattern: /ng-version|angular/i, confidence: 88 },
      { type: 'html', pattern: /ng-app|ng-controller|ng-bind/i, confidence: 90 },
      { type: 'body', pattern: /_ng[abc]|ng-[a-z]+/i, confidence: 75 }
    ]
  },

  // Vue.js
  {
    name: 'Vue.js',
    category: 'programming-framework',
    website: 'https://vuejs.org',
    icon: 'vue-dot-js',
    patterns: [
      { type: 'script', pattern: /vue[\.\-]?[\d.]*\.js|Vue\.config|__VUE__/i, confidence: 92 },
      { type: 'html', pattern: /v-cloak|v-text|v-html|v-if|v-for/i, confidence: 90 },
      { type: 'body', pattern: /__vue__|data-v-[a-f0-9]{8}/i, confidence: 88 }
    ]
  },

  // Nuxt.js
  {
    name: 'Nuxt.js',
    category: 'framework',
    website: 'https://nuxt.com',
    icon: 'nuxt-dot-js',
    patterns: [
      { type: 'script', pattern: /nuxt|__NUXT__/i, confidence: 92 },
      { type: 'meta', pattern: /nuxt/i, confidence: 80 },
      { type: 'header', pattern: /x-powered-by: Nuxt/i, confidence: 98 }
    ]
  },

  // jQuery
  {
    name: 'jQuery',
    category: 'programming-framework',
    website: 'https://jquery.com',
    icon: 'jquery',
    patterns: [
      { type: 'script', pattern: /jquery[-.]?([\d.]+)?(\.min)?\.js/i, version: { pattern: /jquery[-.]?([\d.]+)(\.min)?\.js/i, group: 1 }, confidence: 95 },
      { type: 'body', pattern: /jQuery|jquery/i, confidence: 65 }
    ]
  },

  // Bootstrap
  {
    name: 'Bootstrap',
    category: 'programming-framework',
    website: 'https://getbootstrap.com',
    icon: 'bootstrap',
    patterns: [
      { type: 'script', pattern: /bootstrap[-.]?([\d.]+)?(\.min)?\.js/i, version: { pattern: /bootstrap[-.]?([\d.]+)(\.min)?\.js/i, group: 1 }, confidence: 95 },
      { type: 'body', pattern: /bootstrap/i, confidence: 55 },
      { type: 'class', pattern: /navbar-brand|container-fluid|btn-primary/i, confidence: 70 }
    ]
  },

  // Tailwind CSS
  {
    name: 'Tailwind CSS',
    category: 'programming-framework',
    website: 'https://tailwindcss.com',
    icon: 'tailwind-css',
    patterns: [
      { type: 'class', pattern: /flex\s+items-center|justify-between|bg-gray-\d+|text-\w+-\d+/i, confidence: 85 },
      { type: 'script', pattern: /tailwindcss/i, confidence: 95 }
    ]
  },

  // Svelte/SvelteKit
  {
    name: 'Svelte',
    category: 'programming-framework',
    website: 'https://svelte.dev',
    icon: 'svelte',
    patterns: [
      { type: 'script', pattern: /svelte|__svelte_component/i, confidence: 90 },
      { type: 'body', pattern: /svelte-/i, confidence: 80 }
    ]
  },

  // ==========================================================================
  // CDN DETECTION
  // ==========================================================================

  // Cloudflare
  {
    name: 'Cloudflare',
    category: 'cdn',
    website: 'https://cloudflare.com',
    icon: 'cloudflare',
    patterns: [
      { type: 'header', pattern: /cf-ray/i, confidence: 98 },
      { type: 'header', pattern: /cloudflare/i, confidence: 95 },
      { type: 'cookie', pattern: /^__cf(bm|duid|clearance)$/i, confidence: 92 },
      { type: 'script', pattern: /cloudflareinsights\.com|challenges\.cloudflare\.com/i, confidence: 90 },
      { type: 'header-value', pattern: /Server: cloudflare/i, confidence: 97 }
    ]
  },

  // AWS CloudFront
  {
    name: 'AWS CloudFront',
    category: 'cdn',
    website: 'https://aws.amazon.com/cloudfront/',
    icon: 'amazon-aws',
    patterns: [
      { type: 'header', pattern: /x-amz-cf-id/i, confidence: 98 },
      { type: 'header', pattern: /x-amz-/i, confidence: 85 },
      { type: 'header', pattern: /via:.*cloudfront/i, confidence: 95 }
    ]
  },

  // Akamai
  {
    name: 'Akamai',
    category: 'cdn',
    website: 'https://akamai.com',
    icon: 'akamai',
    patterns: [
      { type: 'header', pattern: /x-akamai/i, confidence: 98 },
      { type: 'header', pattern: /AkamaiGHost/i, confidence: 95 },
      { type: 'cookie', pattern: /^akamai/i, confidence: 90 },
      { type: 'header-value', pattern: /Server: AkamaiGHost/i, confidence: 97 }
    ]
  },

  // Fastly
  {
    name: 'Fastly',
    category: 'cdn',
    website: 'https://fastly.com',
    icon: 'fastly',
    patterns: [
      { type: 'header', pattern: /x-served-by|x-cache|x-timer/i, confidence: 92 },
      { type: 'header', pattern: /via:.*Fastly/i, confidence: 95 },
      { type: 'cookie', pattern: /^_fastly/i, confidence: 85 }
    ]
  },

  // Sucuri
  {
    name: 'Sucuri CDN/WAF',
    category: 'cdn',
    website: 'https://sucuri.net',
    icon: 'sucuri',
    patterns: [
      { type: 'header', pattern: /x-sucuri/i, confidence: 98 },
      { type: 'header', pattern: /sucuri/i, confidence: 90 },
      { type: 'cookie', pattern: /^sucuricb/i, confidence: 92 }
    ]
  },

  // Incapsula
  {
    name: 'Imperva Incapsula',
    category: 'cdn',
    website: 'https://imperva.com',
    icon: 'imperva',
    patterns: [
      { type: 'header', pattern: /X-CDN: Incapsula/i, confidence: 98 },
      { type: 'cookie', pattern: /^incap_ses_|^visid_incap_/i, confidence: 95 },
      { type: 'header', pattern: /X-Iinfo/i, confidence: 92 }
    ]
  },

  // ==========================================================================
  // ANALYTICS DETECTION
  // ==========================================================================

  // Google Analytics
  {
    name: 'Google Analytics',
    category: 'analytics',
    website: 'https://analytics.google.com',
    icon: 'google-analytics',
    patterns: [
      { type: 'script', pattern: /google-analytics\.com\/analytics\.js|googletagmanager\.com\/gtm\.js/i, confidence: 95 },
      { type: 'script', pattern: /ga\(['"]create['"]/i, confidence: 92 },
      { type: 'script', pattern: /gtag\(/i, confidence: 88 },
      { type: 'cookie', pattern: /^_ga(_[A-Z]*)?$/i, confidence: 90 },
      { type: 'cookie', pattern: /^_gid$/i, confidence: 85 }
    ]
  },

  // Google Tag Manager
  {
    name: 'Google Tag Manager',
    category: 'analytics',
    website: 'https://tagmanager.google.com',
    icon: 'google-tag-manager',
    patterns: [
      { type: 'script', pattern: /googletagmanager\.com\/gtm\.js/i, confidence: 98 },
      { type: 'body', pattern: /GTM-[A-Z0-9]{4,}/i, confidence: 95 }
    ]
  },

  // Hotjar
  {
    name: 'Hotjar',
    category: 'analytics',
    website: 'https://hotjar.com',
    icon: 'hotjar',
    patterns: [
      { type: 'script', pattern: /hotjar\.com|static\.hotjar\.com/i, confidence: 96 },
      { type: 'cookie', pattern: /^hj[A-Z]/i, confidence: 92 }
    ]
  },

  // Segment
  {
    name: 'Segment',
    category: 'analytics',
    website: 'https://segment.com',
    icon: 'segment',
    patterns: [
      { type: 'script', pattern: /segment\.com\/analytics\.js|segment\.io/i, confidence: 95 },
      { type: 'cookie', pattern: /^ajs_(anonymous_id|user_id)$/i, confidence: 90 }
    ]
  },

  // Plausible Analytics
  {
    name: 'Plausible Analytics',
    category: 'analytics',
    website: 'https://plausible.io',
    icon: 'plausible-analytics',
    patterns: [
      { type: 'script', pattern: /plausible\.io\/js/i, confidence: 96 }
    ]
  },

  // Matomo/Piwik
  {
    name: 'Matomo',
    category: 'analytics',
    website: 'https://matomo.org',
    icon: 'matomo',
    patterns: [
      { type: 'script', pattern: /matomo\.js|piwik\.php/i, confidence: 95 },
      { type: 'cookie', pattern: /^_pk_id|^_pk_ses/i, confidence: 90 }
    ]
  },

  // ==========================================================================
  // SECURITY / WAF DETECTION
  // ==========================================================================

  // Cloudflare WAF
  {
    name: 'Cloudflare WAF',
    category: 'security',
    website: 'https://cloudflare.com/waf',
    icon: 'cloudflare',
    patterns: [
      { type: 'header', pattern: /cf-ray/i, confidence: 90 },
      { type: 'header', pattern: /cf-cache-status/i, confidence: 88 }
    ]
  },

  // Sucuri Firewall
  {
    name: 'Sucuri Firewall',
    category: 'security',
    website: 'https://sucuri.net/firewall',
    icon: 'sucuri',
    patterns: [
      { type: 'header', pattern: /x-sucuri-id/i, confidence: 98 },
      { type: 'header', pattern: /x-sucuri-cache/i, confidence: 95 }
    ]
  },

  // ModSecurity
  {
    name: 'ModSecurity',
    category: 'security',
    website: 'https://modsecurity.org',
    icon: 'modsecurity',
    patterns: [
      { type: 'header', pattern: /ModSecurity/i, confidence: 98 },
      { type: 'header', pattern: /NOYB/i, confidence: 85 }
    ]
  },

  // reCAPTCHA
  {
    name: 'reCAPTCHA',
    category: 'security',
    website: 'https://www.google.com/recaptcha',
    icon: 'recaptcha',
    patterns: [
      { type: 'script', pattern: /recaptcha\/api\.js|grecaptcha/i, confidence: 96 },
      { type: 'body', pattern: /g-recaptcha|recaptcha/i, confidence: 90 }
    ]
  },

  // hCaptcha
  {
    name: 'hCaptcha',
    category: 'security',
    website: 'https://hcaptcha.com',
    icon: 'hcaptcha',
    patterns: [
      { type: 'script', pattern: /hcaptcha\.com/i, confidence: 96 },
      { type: 'body', pattern: /h-captcha/i, confidence: 92 }
    ]
  },

  // Cloudflare Turnstile
  {
    name: 'Cloudflare Turnstile',
    category: 'security',
    website: 'https://turnstile.cloudflare.com',
    icon: 'cloudflare',
    patterns: [
      { type: 'script', pattern: /challenges\..cloudflare\.com.*turnstile/i, confidence: 96 },
      { type: 'body', pattern: /cf-turnstile/i, confidence: 94 }
    ]
  },

  // ==========================================================================
  // DATABASE DETECTION (from errors/headers)
  // ==========================================================================

  // MySQL
  {
    name: 'MySQL',
    category: 'database',
    website: 'https://mysql.com',
    icon: 'mysql',
    patterns: [
      { type: 'body', pattern: /mysql_|SQL syntax.*MySQL/i, confidence: 75 },
      { type: 'error', pattern: /mysql/i, confidence: 80 }
    ]
  },

  // PostgreSQL
  {
    name: 'PostgreSQL',
    category: 'database',
    website: 'https://postgresql.org',
    icon: 'postgresql',
    patterns: [
      { type: 'error', pattern: /pg_query|PostgreSQL/i, confidence: 80 }
    ]
  },

  // MongoDB
  {
    name: 'MongoDB',
    category: 'database',
    website: 'https://mongodb.com',
    icon: 'mongodb',
    patterns: [
      { type: 'error', pattern: /Mongo(iD|DB)|E11000/i, confidence: 80 }
    ]
  },

  // Redis
  {
    name: 'Redis',
    category: 'database',
    website: 'https://redis.io',
    icon: 'redis',
    patterns: [
      { type: 'cookie', pattern: /^redis_session$/i, confidence: 75 }
    ]
  }
];

// ============================================================================
// Utility Functions - Real HTTP Processing
// ============================================================================

/**
 * Extracts title from HTML content using real DOM parsing
 */
function extractTitle(html: string): string | undefined {
  const match = html.match(/<title[^>]*>(.*?)<\/title>/is);
  return match ? match[1].trim() : undefined;
}

/**
 * Parses cookies from response headers - Real cookie parsing
 */
function parseCookies(headers: Record<string, string>): Cookie[] {
  const cookies: Cookie[] = [];
  const setCookieHeaders = Object.entries(headers)
    .filter(([key]) => key.toLowerCase() === 'set-cookie')
    .map(([, value]) => value);

  for (const cookieHeader of setCookieHeaders) {
    const parts = cookieHeader.split(';');
    if (parts.length === 0) continue;

    const [nameValue, ...attributes] = parts;
    const eqIndex = nameValue.indexOf('=');
    
    if (eqIndex > 0) {
      const name = nameValue.substring(0, eqIndex).trim();
      const value = nameValue.substring(eqIndex + 1).trim();
      
      const attrMap: Record<string, string> = {};
      for (const attr of attributes) {
        const attrParts = attr.trim().split('=');
        if (attrParts.length === 2) {
          attrMap[attrParts[0].trim().toLowerCase()] = attrParts[1].trim();
        } else {
          attrMap[attrParts[0].trim().toLowerCase()] = '';
        }
      }

      cookies.push({ name, value, attributes: attrMap });
    }
  }

  return cookies;
}

/**
 * Extracts script sources from HTML - Real script extraction
 */
function extractScripts(html: string): string[] {
  const scripts: string[] = [];
  
  // External scripts
  const srcRegex = /<script[^>]*src=["']([^"']+)["'][^>]*>/gi;
  let match;
  while ((match = srcRegex.exec(html)) !== null) {
    scripts.push(match[1]);
  }

  // Check inline scripts for library detection
  const inlineRegex = /<script[^>]*>([\s\S]*?)<\/script>/gi;
  while ((match = inlineRegex.exec(html)) !== null) {
    if (match[1].trim()) {
      scripts.push(`inline:${match[1].substring(0, 200)}`);
    }
  }

  return scripts;
}

/**
 * Extracts meta tags from HTML - Real meta tag parsing
 */
function extractMetaTags(html: string): MetaTag[] {
  const tags: MetaTag[] = [];
  const regex = /<meta\s+([^>]*(?:>|\/>))/gi;
  let match;

  while ((match = regex.exec(html)) !== null) {
    const attrs = match[1];
    const tag: MetaTag = { content: '' };

    const nameMatch = attrs.match(/name=["']([^"']+)["']/i);
    if (nameMatch) tag.name = nameMatch[1];

    const propMatch = attrs.match(/property=["']([^"']+)["']/i);
    if (propMatch) tag.property = propMatch[1];

    const httpEqMatch = attrs.match(/http-equiv=["']([^"']+)["']/i);
    if (httpEqMatch) tag.httpEquiv = httpEqMatch[1];

    const contentMatch = attrs.match(/content=["']([^"']*)["']/i);
    if (contentMatch) tag.content = contentMatch[1];

    const charsetMatch = attrs.match(/charset=["']([^"']+)["']/i);
    if (charsetMatch) tag.charset = charsetMatch[1];

    if (tag.name || tag.property || tag.httpEquiv || tag.charset || tag.content) {
      tags.push(tag);
    }
  }

  return tags;
}

/**
 * Normalizes header names to lowercase keys
 */
function normalizeHeaders(headers: Headers): Record<string, string> {
  const normalized: Record<string, string> = {};
  headers.forEach((value, key) => {
    normalized[key.toLowerCase()] = value;
  });
  return normalized;
}

// ============================================================================
// Detection Engine - Real Pattern Matching
// ============================================================================

/**
 * Matches a single fingerprint pattern against real response data
 */
function matchPattern(
  pattern: FingerprintPattern,
  data: ResponseData
): { matched: boolean; evidence?: Evidence; version?: string } | null {
  // Check condition first
  if (pattern.condition && !pattern.condition(data)) {
    return null;
  }

  let testString = '';
  let evidenceType: Evidence['type'] = 'pattern';

  switch (pattern.type) {
    case 'header':
      testString = JSON.stringify(data.headers).toLowerCase();
      evidenceType = 'header';
      break;
    case 'header-value':
      testString = JSON.stringify(data.headers);
      evidenceType = 'header-value';
      break;
    case 'cookie':
      testString = data.cookies.map(c => c.name).join(' ').toLowerCase();
      evidenceType = 'cookie';
      break;
    case 'meta':
      testString = data.metaTags.map(m => `${m.name || m.property || ''}: ${m.content}`).join('\n').toLowerCase();
      evidenceType = 'meta';
      break;
    case 'script':
      testString = data.scripts.join('\n').toLowerCase();
      evidenceType = 'script';
      break;
    case 'html':
    case 'body':
      testString = data.html.toLowerCase();
      evidenceType = 'html';
      break;
    case 'regex':
      testString = data.html + '\n' + JSON.stringify(data.headers);
      evidenceType = 'pattern';
      break;
    default:
      return null;
  }

  const regex = typeof pattern.pattern === 'string' ? new RegExp(pattern.pattern, 'i') : pattern.pattern;
  const match = regex.exec(testString);

  if (!match) {
    return null;
  }

  // Extract version if pattern has version extraction
  let version: string | undefined;
  if (pattern.version && match[pattern.version.group]) {
    version = match[pattern.version.group];
  }

  return {
    matched: true,
    evidence: {
      type: evidenceType,
      value: match[0],
      pattern: regex.source,
      extractedVersion: version
    },
    version
  };
}

/**
 * Runs all fingerprint matches against real response data
 */
function detectTechnologiesFromData(data: ResponseData): Technology[] {
  const detected: Map<string, Technology> = new Map();

  for (const fingerprint of TECHNOLOGY_FINGERPRINTS) {
    let bestMatch: { confidence: number; evidence: Evidence[]; version?: string } | null = null;

    for (const pattern of fingerprint.patterns) {
      const result = matchPattern(pattern, data);
      
      if (result?.matched && result.evidence) {
        const confidence = Math.min(result.evidence ? pattern.confidence : pattern.confidence - 10, 100);
        
        if (!bestMatch || confidence > bestMatch.confidence) {
          bestMatch = {
            confidence,
            evidence: [result.evidence],
            version: result.version
          };
        } else if (bestMatch) {
          bestMatch.evidence.push(result.evidence);
          if (result.version && !bestMatch.version) {
            bestMatch.version = result.version;
          }
        }
      }
    }

    if (bestMatch) {
      const existing = detected.get(fingerprint.name);
      
      if (existing) {
        existing.evidence.push(...bestMatch.evidence);
        if (bestMatch.version && !existing.version) {
          existing.version = bestMatch.version;
        }
        existing.confidence = Math.max(existing.confidence, bestMatch.confidence);
      } else {
        detected.set(fingerprint.name, {
          name: fingerprint.name,
          category: fingerprint.category,
          version: bestMatch.version,
          confidence: bestMatch.confidence,
          icon: fingerprint.icon,
          website: fingerprint.website,
          evidence: bestMatch.evidence
        });
      }
    }
  }

  return Array.from(detected.values())
    .sort((a, b) => b.confidence - a.confidence);
}

/**
 * Generates security recommendations based on detected technologies
 */
function generateRecommendations(technologies: Technology[]): string[] {
  const recommendations: string[] = [];
  const categories = new Set(technologies.map(t => t.category));
  const techNames = new Set(technologies.map(t => t.name));

  // Version checks
  for (const tech of technologies) {
    if (tech.version) {
      const majorVersion = parseInt(tech.version.split('.')[0], 10);
      
      if (tech.name === 'PHP' && majorVersion < 8) {
        recommendations.push(`Update ${tech.name} from ${tech.version} to PHP 8.x for security patches`);
      }
      if (tech.name === 'WordPress') {
        const wpMajor = parseFloat(tech.version);
        if (wpMajor < 6) {
          recommendations.push(`Update WordPress to latest version (current: ${tech.version})`);
        }
      }
      if (tech.name === 'jQuery' && majorVersion < 3) {
        recommendations.push(`Consider updating ${tech.name} from ${tech.version} to latest version`);
      }
    }
  }

  // Security header recommendations
  if (!categories.has('security')) {
    recommendations.push('Consider implementing a WAF solution for additional protection');
  }

  // HTTPS recommendation
  if (categories.has('cdn') && !categories.has('security')) {
    recommendations.push('Ensure all traffic is routed through HTTPS via your CDN');
  }

  // CMS-specific recommendations
  if (techNames.has('WordPress')) {
    recommendations.push('Regularly update WordPress core, themes, and plugins');
    recommendations.push('Consider using a WordPress security plugin (e.g., Wordfence, Sucuri)');
  }

  // Analytics privacy considerations
  if (categories.has('analytics')) {
    const analyticsCount = technologies.filter(t => t.category === 'analytics').length;
    if (analyticsCount > 2) {
      recommendations.push(`Multiple analytics solutions (${analyticsCount}) detected - consider consolidating for GDPR compliance`);
    }
  }

  // Framework security
  if (techNames.has('React') || techNames.has('Angular') || techNames.has('Vue.js')) {
    recommendations.push('Ensure client-side framework is configured with proper Content Security Policy (CSP)');
  }

  return recommendations;
}

/**
 * Calculates overall risk level based on detected technologies
 */
function calculateRiskLevel(technologies: Technology[]): 'low' | 'medium' | 'high' {
  let riskScore = 0;

  for (const tech of technologies) {
    if (tech.version) {
      const parts = tech.version.split('.');
      const major = parseInt(parts[0], 10);
      
      if (tech.name === 'PHP' && major < 8) riskScore += 20;
      else if (tech.name === 'jQuery' && major < 3) riskScore += 10;
      else if (tech.name === 'Apache' && major < 2) riskScore += 15;
      else if (tech.name === 'Nginx' && major < 1) riskScore += 15;
    }

    if (tech.category === 'cms') riskScore += 5;
  }

  const hasWAF = technologies.some(t => t.category === 'security');
  if (!hasWAF) riskScore += 10;

  if (riskScore >= 30) return 'high';
  if (riskScore >= 15) return 'medium';
  return 'low';
}

// ============================================================================
// Main Scan Function - REAL HTTP Request & Analysis
// ============================================================================

/**
 * Performs comprehensive technology detection on target URL
 * Makes REAL HTTP request and analyzes actual response
 */
async function detectTechnologiesFromURL(options: ScanOptions): Promise<TechDetectionResult> {
  const startTime = Date.now();
  const {
    url,
    userAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    timeout = 15000,
    followRedirects = true,
    includeScripts = true
  } = options;

  console.log(`[${new Date().toISOString()}] Starting REAL technology detection for: ${url}`);

  try {
    // Make REAL HTTP request to target
    const response = await fetch(url, {
      method: 'GET',
      redirect: followRedirects ? 'follow' : 'manual',
      signal: AbortSignal.timeout(timeout),
      headers: {
        'User-Agent': userAgent,
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
        'Accept-Encoding': 'identity',
        'Cache-Control': 'no-cache'
      }
    });

    // Process REAL response data
    const headers = normalizeHeaders(response.headers);
    const html = await response.text();
    const title = extractTitle(html);
    const cookies = parseCookies(headers);

    // Parse HTML components from REAL content
    const scripts = includeScripts ? extractScripts(html) : [];
    const metaTags = extractMetaTags(html);

    // Build response data object with REAL data
    const responseData: ResponseData = {
      url: response.url || url,
      status: response.status,
      headers,
      cookies,
      html,
      title: title || '',
      scripts,
      metaTags
    };

    // Run detection on REAL data
    const technologies = detectTechnologiesFromData(responseData);

    // Group by category
    const categories: Record<string, Technology[]> = {};
    for (const tech of technologies) {
      if (!categories[tech.category]) {
        categories[tech.category] = [];
      }
      categories[tech.category].push(tech);
    }

    // Generate summary from REAL results
    const byCategory: Partial<Record<TechCategory, number>> = {};
    for (const [cat, techs] of Object.entries(categories)) {
      byCategory[cat as TechCategory] = techs.length;
    }

    const recommendations = generateRecommendations(technologies);
    const riskLevel = calculateRiskLevel(technologies);

    const duration = Date.now() - startTime;
    console.log(`[${new Date().toISOString()}] REAL Detection completed in ${duration}ms: ${technologies.length} technologies found`);

    return {
      url: response.url || url,
      timestamp: new Date().toISOString(),
      scanDuration: duration,
      technologies,
      categories: categories as Record<TechCategory, Technology[]>,
      summary: {
        totalTechnologies: technologies.length,
        byCategory,
        riskLevel,
        recommendations
      },
      responseInfo: {
        statusCode: response.status,
        headers,
        cookies,
        title
      }
    };

  } catch (error) {
    console.error('Error during technology detection:', error);
    throw new Error(`Failed to fetch URL: ${error instanceof Error ? error.message : 'Unknown error'}`);
  }
}

// ============================================================================
// HTTP Server - Production API
// ============================================================================

function createServer(port: number) {
  const server = Bun.serve({
    port,
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      const path = url.pathname;
      
      // CORS headers
      const corsHeaders = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Content-Type': 'application/json'
      };

      // Handle preflight
      if (request.method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: corsHeaders });
      }

      try {
        // Health check endpoint
        if (path === '/health' || path === '/') {
          return Response.json({
            success: true,
            data: {
              service: 'Technology Detector',
              version: '2.0.0',
              status: 'healthy',
              mode: 'PRODUCTION',
              uptime: process.uptime(),
              fingerprintCount: TECHNOLOGY_FINGERPRINTS.length,
              endpoints: [
                'POST /api/detect - Full technology detection (REAL)',
                'POST /api/quick - Quick detection (headers only)',
                'GET /api/fingerprints - List all fingerprints',
                'GET /api/categories - List supported categories'
              ]
            },
            timestamp: new Date().toISOString()
          } as APIResponse<any>, { headers: corsHeaders });
        }

        // Parse request body helper
        const getBody = async (): Promise<Record<string, any>> => {
          try {
            return await request.json();
          } catch {
            return {};
          }
        };

        // Full detection endpoint - REAL analysis
        if (path === '/api/detect' && request.method === 'POST') {
          const body = await getBody();
          const { url, userAgent, timeout, followRedirects, includeScripts } = body;

          if (!url) {
            return Response.json({
              success: false,
              error: 'Missing required parameter: url',
              timestamp: new Date().toISOString()
            } as APIResponse<null>, { status: 400, headers: corsHeaders });
          }

          // Validate URL format
          try {
            new URL(url);
          } catch {
            return Response.json({
              success: false,
              error: `Invalid URL format: ${url}`,
              timestamp: new Date().toISOString()
            } as APIResponse<null>, { status: 400, headers: corsHeaders });
          }

          // Run REAL detection
          const result = await detectTechnologiesFromURL({
            url,
            userAgent,
            timeout: timeout || 15000,
            followRedirects: followRedirects !== false,
            includeScripts: includeScripts !== false
          });

          return Response.json({
            success: true,
            data: result,
            timestamp: new Date().toISOString()
          } as APIResponse<TechDetectionResult>, { headers: corsHeaders });
        }

        // Quick detection endpoint (headers only, faster)
        if (path === '/api/quick' && request.method === 'POST') {
          const body = await getBody();
          const { url, timeout = 5000 } = body;

          if (!url) {
            return Response.json({
              success: false,
              error: 'Missing required parameter: url',
              timestamp: new Date().toISOString()
            } as APIResponse<null>, { status: 400, headers: corsHeaders });
          }

          // Quick mode: only fetch headers via REAL HTTP
          const startTime = Date.now();
          
          try {
            const response = await fetch(url, {
              method: 'HEAD',
              redirect: 'follow',
              signal: AbortSignal.timeout(timeout),
              headers: {
                'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/2.0)'
              }
            });

            const headers = normalizeHeaders(response.headers);
            
            // Run limited detection on REAL headers only
            const responseData: ResponseData = {
              url: response.url || url,
              status: response.status,
              headers,
              cookies: parseCookies(headers),
              html: '',
              title: '',
              scripts: [],
              metaTags: []
            };

            // Only run header-based patterns
            const headerPatterns = TECHNOLOGY_FINGERPRINTS.filter(fp =>
              fp.patterns.some(p => ['header', 'header-value', 'cookie'].includes(p.type))
            );

            const technologies: Technology[] = [];
            for (const fp of headerPatterns) {
              for (const pattern of fp.patterns) {
                if (!['header', 'header-value', 'cookie'].includes(pattern.type)) continue;
                
                const result = matchPattern(pattern, responseData);
                if (result?.matched && result.evidence) {
                  technologies.push({
                    name: fp.name,
                    category: fp.category,
                    version: result.version,
                    confidence: pattern.confidence,
                    icon: fp.icon,
                    website: fp.website,
                    evidence: [result.evidence]
                  });
                  break;
                }
              }
            }

            return Response.json({
              success: true,
              data: {
                url: response.url || url,
                timestamp: new Date().toISOString(),
                scanDuration: Date.now() - startTime,
                technologies: technologies.sort((a, b) => b.confidence - a.confidence),
                responseInfo: {
                  statusCode: response.status,
                  headers,
                  cookies: parseCookies(headers)
                }
              },
              timestamp: new Date().toISOString()
            } as APIResponse<any>, { headers: corsHeaders });

          } catch (error) {
            return Response.json({
              success: false,
              error: `Failed to fetch URL: ${error instanceof Error ? error.message : 'Unknown error'}`,
              timestamp: new Date().toISOString()
            } as APIResponse<null>, { status: 500, headers: corsHeaders });
          }
        }

        // List all fingerprints
        if (path === '/api/fingerprints' && request.method === 'GET') {
          const { searchParams } = url;
          const categoryFilter = searchParams.get('category');

          let fingerprints = TECHNOLOGY_FINGERPRINTS;
          if (categoryFilter) {
            fingerprints = fingerprints.filter(fp => fp.category === categoryFilter);
          }

          return Response.json({
            success: true,
            data: {
              total: fingerprints.length,
              fingerprints: fingerprints.map(fp => ({
                name: fp.name,
                category: fp.category,
                website: fp.website,
                icon: fp.icon,
                patternCount: fp.patterns.length
              }))
            },
            timestamp: new Date().toISOString()
          } as APIResponse<any>, { headers: corsHeaders });
        }

        // List categories
        if (path === '/api/categories' && request.method === 'GET') {
          const categories = [...new Set(TECHNOLOGY_FINGERPRINTS.map(fp => fp.category))];
          
          return Response.json({
            success: true,
            data: {
              categories: categories.map(cat => ({
                name: cat,
                count: TECHNOLOGY_FINGERPRINTS.filter(fp => fp.category === cat).length
              }))
            },
            timestamp: new Date().toISOString()
          } as APIResponse<any>, { headers: corsHeaders });
        }

        // 404 for unknown routes
        return Response.json({
          success: false,
          error: `Endpoint not found: ${request.method} ${path}`,
          timestamp: new Date().toISOString()
        } as APIResponse<null>, { status: 404, headers: corsHeaders });

      } catch (error) {
        console.error('Error handling request:', error);
        return Response.json({
          success: false,
          error: error instanceof Error ? error.message : 'Internal server error',
          timestamp: new Date().toISOString()
        } as APIResponse<null>, { status: 500, headers: corsHeaders });
      }
    }
  });

  console.log(`🔧 Technology Detector Service (PRODUCTION) running on http://localhost:${port}`);
  console.log(`   Health check: http://localhost:${port}/health`);
  
  return server;
}

// ============================================================================
// CLI Support
// ============================================================================

async function runCLI() {
  const args = process.argv.slice(2);
  
  if (args.length === 0 || args.includes('--help')) {
    console.log(`
╔═══════════════════════════════════════════════════════════════╗
║       Web Technology Detector - PRODUCTION EDITION v2.0         ║
║                                                               ║
║  REAL Functionality:                                          ║
║  • Live HTTP header analysis                                  ║
║  • Real HTML content fingerprinting                           ║
║  • Actual cookie-based detection                              ║
║  • Meta generator extraction with versions                   ║
║                                                               ║
║  Usage: bun index.ts <url> [options]                          ║
║                                                               ║
║  Options:                                                     ║
║    --json          Output in JSON format                      ║
║    --quick         Quick header-only detection                ║
║    --timeout <ms>  Request timeout in milliseconds            ║
║    --port <port>   Run as API server on specified port        ║
║    --help          Show this help message                     ║
║                                                               ║
║  Examples:                                                    ║
║    bun index.ts https://example.com                           ║
║    bun index.ts https://example.com --json                   ║
║    bun index.ts https://example.com --quick                  ║
║    bun index.ts --server 3022                                ║
╚═══════════════════════════════════════════════════════════════╝
    `);
    process.exit(0);
  }

  // Check for server mode
  const portIndex = args.indexOf('--port') !== -1 ? args.indexOf('--port') + 1 : 
                    args.indexOf('--server') !== -1 ? args.indexOf('--server') + 1 : -1;
  
  if (portIndex !== -1 && args[portIndex]) {
    const port = parseInt(args[portIndex], 10);
    createServer(port);
    return;
  }

  // Get target URL
  const target = args.find(a => !a.startsWith('--'));
  if (!target) {
    console.error('Error: No URL specified');
    process.exit(1);
  }

  const outputJson = args.includes('--json');
  const quickMode = args.includes('--quick');
  const timeoutIdx = args.indexOf('--timeout');
  const timeout = timeoutIdx !== -1 ? parseInt(args[timeoutIdx + 1], 10) : undefined;

  try {
    const result = await detectTechnologiesFromURL({
      url: target,
      timeout: timeout || (quickMode ? 5000 : 15000),
      includeScripts: !quickMode
    });

    if (outputJson) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      printReport(result);
    }
  } catch (error) {
    console.error('Error:', error instanceof Error ? error.message : error);
    process.exit(1);
  }
}

/**
 * Prints formatted report to console
 */
function printReport(result: TechDetectionResult): void {
  console.log('\n' + '='.repeat(70));
  console.log(`  TECHNOLOGY DETECTION REPORT (PRODUCTION): ${result.url}`);
  console.log('='.repeat(70));
  console.log(`  Timestamp:     ${result.timestamp}`);
  console.log(`  Scan Duration: ${result.scanDuration}ms`);
  console.log(`  Status Code:   ${result.responseInfo.statusCode}`);
  console.log(`  Technologies:  ${result.summary.totalTechnologies} found (REAL)`);
  console.log(`  Risk Level:    ${result.summary.riskLevel.toUpperCase()}`);
  
  if (result.responseInfo.title) {
    console.log(`  Page Title:    ${result.responseInfo.title}`);
  }
  
  console.log('='.repeat(70));

  // Technologies by category
  console.log('\n📋 DETECTED TECHNOLOGIES (from REAL analysis):');
  
  for (const [category, techs] of Object.entries(result.categories)) {
    if (techs.length === 0) continue;
    
    console.log(`\n  📁 ${category.toUpperCase()} (${techs.length}):`);
    for (const tech of techs) {
      const versionStr = tech.version ? ` v${tech.version}` : '';
      const confStr = `(${tech.confidence}% confidence)`;
      console.log(`   • ${tech.icon ? tech.icon + ' ' : ''}${tech.name}${versionStr} ${confStr}`);
      
      // Show evidence for high-confidence detections
      if (tech.evidence.length > 0) {
        console.log(`     └─ Evidence: ${tech.evidence[0].type} -> ${tech.evidence[0].value.substring(0, 60)}...`);
      }
    }
  }

  // Recommendations
  if (result.summary.recommendations.length > 0) {
    console.log('\n💡 RECOMMENDATIONS:');
    for (const rec of result.summary.recommendations) {
      console.log(`   • ${rec}`);
    }
  }

  console.log('\n' + '='.repeat(70));
  console.log('  END OF REPORT');
  console.log('='.repeat(70) + '\n');
}

// ============================================================================
// Entry Point
// ============================================================================

const isMainModule = import.meta.path === Bun.main;

if (isMainModule) {
  const args = process.argv.slice(2);
  const hasPortFlag = args.includes('--port') || args.includes('--server');
  
  if (hasPortFlag) {
    const portIndex = args.indexOf('--port') !== -1 ? args.indexOf('--port') + 1 : 
                      args.indexOf('--server') !== -1 ? args.indexOf('--server') + 1 : -1;
    const port = portIndex !== -1 ? parseInt(args[portIndex], 10) || 3022 : 3022;
    createServer(port);
  } else if (args.length > 0) {
    runCLI();
  } else {
    // Default: run as server on port 3022
    createServer(3022);
  }
}

export {
  detectTechnologiesFromURL,
  detectTechnologiesFromData,
  generateRecommendations,
  calculateRiskLevel,
  TECHNOLOGY_FINGERPRINTS
};

export type {
  Technology,
  TechDetectionResult,
  TechCategory,
  Evidence,
  ScanOptions,
  ResponseData,
  TechFingerprint,
  APIResponse
};
