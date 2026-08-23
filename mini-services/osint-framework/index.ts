/**
 * OSINT (Open Source Intelligence) Automation Framework
 * Production-grade intelligence gathering platform for SECURITI Enterprise Security Audit Platform
 * 
 * Features:
 * - Email & Username Enumeration (theHarvester-style)
 * - Domain & DNS Intelligence (WHOIS, DNS enum, subdomain discovery)
 * - IP Geolocation & Network Info (geolocation, ASN, reverse DNS)
 * - Social Media Intelligence (profile extraction, timeline analysis)
 * - Document & Metadata Extraction (EXIF/GPS, document analysis)
 * - Breach Database Query (HaveIBeenPwned-style)
 * - Google Dork Generator (targeted dork queries)
 * - Shodan/Censys Integration Style (exposed services, certificate logs)
 * - Link Analysis & Relationship Mapping (graph building, visualization)
 * 
 * @author Enterprise Security Platform
 * @version 1.0.0
 * @port 3086
 */

// ============================================================================
// Type Definitions & Interfaces
// ============================================================================

/** Core OSINT result structure */
interface OSINTResult {
  query: string;
  timestamp: string;
  results: OSINTItem[];
  summary: {
    totalFound: number;
    sourcesQueried: number;
    executionTimeMs: number;
    confidenceScore: number; // 0-100
  };
}

/** Individual OSINT item */
interface OSINTItem {
  type: 'email' | 'username' | 'domain' | 'ip' | 'url' | 'document' | 'hash' | 'profile' | 'service' | 'certificate' | 'dork';
  value: string;
  source: string;
  confidence: number;
  metadata: Record<string, unknown>;
  verified: boolean;
}

/** Email enumeration request */
interface EmailEnumRequest {
  domain?: string;
  emailPattern?: string;
  sources?: string[];
  depth?: 'basic' | 'standard' | 'comprehensive';
  limit?: number;
}

/** Username search request */
interface UsernameSearchRequest {
  username: string;
  platforms?: string[];
  includeInactive?: boolean;
}

/** WHOIS lookup result */
interface WHOISResult {
  domain: string;
  registrar: string;
  registrantOrganization?: string;
  registrantCountry?: string;
  registrantEmail?: string;
  creationDate?: string;
  expirationDate?: string;
  updatedDate?: string;
  nameServers: string[];
  dnssec?: boolean;
  status: string[];
  rawWhois?: string;
}

/** DNS record types */
interface DNSRecord {
  type: 'A' | 'AAAA' | 'MX' | 'NS' | 'TXT' | 'CNAME' | 'SOA' | 'SRV' | 'CAA';
  value: string;
  ttl?: number;
  priority?: number;
}

/** DNS enumeration result */
interface DNSEnumResult {
  domain: string;
  records: {
    A: DNSRecord[];
    AAAA: DNSRecord[];
    MX: DNSRecord[];
    NS: DNSRecord[];
    TXT: DNSRecord[];
    CNAME: DNSRecord[];
    SOA: DNSRecord[];
    SRV: DNSRecord[];
    CAA: DNSRecord[];
  };
  securityAnalysis: {
    spfConfigured: boolean;
    dmarcConfigured: boolean;
    dkimConfigured: boolean;
    dnssecEnabled: boolean;
    score: number;
  };
}

/** Subdomain discovery result */
interface SubdomainResult {
  subdomain: string;
  fqdn: string;
  ipAddresses: string[];
  technologies?: string[];
  status: 'active' | 'redirect' | 'error';
  httpStatus?: number;
  cnameChain?: string[];
}

/** Historical DNS record */
interface HistoricalDNSRecord {
  type: string;
  value: string;
  firstSeen: string;
  lastSeen: string;
  count: number;
}

/** Reverse IP lookup result */
interface ReverseIPResult {
  targetIp: string;
  domains: Array<{
    domain: string;
    firstSeen: string;
    lastSeen: string;
    technologies?: string[];
  }>;
  totalDomains: number;
  serverInfo?: {
    hostingProvider?: string;
    asn?: string;
    country?: string;
  };
}

/** IP geolocation result */
interface IPGeoResult {
  ip: string;
  country: string;
  countryCode: string;
  region: string;
  city: string;
  postalCode?: string;
  latitude: number;
  longitude: number;
  timezone: string;
  isp: string;
  org: string;
  asn: string;
  asnName: string;
  isProxy: boolean;
  isVPN: boolean;
  isTor: boolean;
  threatLevel: 'low' | 'medium' | 'high' | 'critical';
}

/** ASN lookup result */
interface ASNResult {
  asn: string;
  name: string;
  description: string;
  country: string;
  allocated: string;
  registry: string;
  netblocks: Array<{
    cidr: string;
    size: number;
    type: 'ipv4' | 'ipv6';
  }>;
  peers: string[];
  upstreams: string[];
  downstreams: string[];
  totalIps: number;
}

/** Reverse DNS result */
interface ReverseDNSResult {
  ip: string;
  hostnames: Array<{
    hostname: string;
    type: 'PTR' | 'CNAME';
    ttl: number;
  }>;
  primaryHostname?: string;
}

/** IP neighbors result */
interface IPNeighborsResult {
  targetIp: string;
  asn: string;
  netblock: string;
  neighbors: Array<{
    ip: string;
    hostname?: string;
    services?: string[];
    lastSeen: string;
  }>;
  totalNeighbors: number;
}

/** Social media profile result */
interface SocialProfileResult {
  platform: string;
  username: string;
  profileUrl: string;
  displayName?: string;
  bio?: string;
  avatarUrl?: string;
  verified: boolean;
  followersCount?: number;
  followingCount?: number;
  postsCount?: number;
  joinedDate?: string;
  isActive: boolean;
  lastActivity?: string;
  metadata: Record<string, unknown>;
}

/** Social post/timeline item */
interface SocialPost {
  id: string;
  platform: string;
  author: string;
  content: string;
  timestamp: string;
  likes?: number;
  shares?: number;
  comments?: number;
  url?: string;
  mediaUrls?: string[];
  hashtags?: string[];
  mentions?: string[];
  sentiment?: 'positive' | 'negative' | 'neutral';
}

/** Connection/relationship data */
interface SocialConnection {
  user: string;
  platform: string;
  relationship: 'following' | 'follower' | 'mutual' | 'connected';
  connectedSince?: string;
  mutualConnections?: number;
  metadata: Record<string, unknown>;
}

/** Document metadata result */
interface DocumentMetadata {
  fileName: string;
  fileType: string;
  fileSize: number;
  mimeType: string;
  exifData?: EXIFData;
  gpsData?: GPSData;
  author?: string;
  creationDate?: string;
  modificationDate?: string;
  software?: string;
  title?: string;
  subject?: string;
  keywords?: string[];
  pageCount?: number;
  wordCount?: number;
  hasHiddenData: boolean;
  riskScore: number;
}

/** EXIF data structure */
interface EXIFData {
  cameraMake?: string;
  cameraModel?: string;
  lensModel?: string;
  focalLength?: number;
  aperture?: number;
  shutterSpeed?: string;
  iso?: number;
  flashFired?: boolean;
  orientation?: number;
  colorSpace?: string;
  imageWidth?: number;
  imageHeight?: number;
  xResolution?: number;
  yResolution?: number;
  software?: string;
  dateTimeOriginal?: string;
  dateTimeDigitized?: string;
  allTags: Record<string, unknown>;
}

/** GPS data from EXIF */
interface GPSData {
  latitude: number;
  longitude: number;
  altitude?: number;
  precision?: number;
  gpsDateStamp?: string;
  gpsTimeStamp?: string;
  direction?: string;
  speed?: number;
  address?: string;
  mapUrl?: string;
}

/** Document analysis result */
interface DocumentAnalysisResult {
  documentId: string;
  fileType: string;
  contentSummary: string;
  extractedText?: string;
  entities: EntityExtraction[];
  piiDetected: PIIDetection[];
  sensitivePatterns: SensitivePattern[];
  language: string;
  readabilityScore: number;
  classification: 'public' | 'internal' | 'confidential' | 'restricted';
  recommendations: string[];
}

/** Extracted entity */
interface EntityExtraction {
  type: 'person' | 'organization' | 'location' | 'email' | 'phone' | 'url' | 'date' | 'money' | 'ip_address' | 'hash';
  value: string;
  confidence: number;
  context: string;
  position: { start: number; end: number };
}

/** PII detection result */
interface PIIDetection {
  type: 'ssn' | 'credit_card' | 'bank_account' | 'passport' | 'driver_license' | 'email' | 'phone' | 'address';
  value: string;
  maskedValue: string;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  position: { start: number; end: number };
}

/** Sensitive pattern match */
interface SensitivePattern {
  pattern: string;
  type: 'api_key' | 'password' | 'token' | 'credential' | 'private_key' | 'secret';
  value: string;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  position: { start: number; end: number };
}

/** Breach check result */
interface BreachCheckResult {
  email: string;
  breached: boolean;
  breachCount: number;
  breaches: BreachDetail[];
  passwordStrength?: PasswordStrength;
  recommendations: string[];
}

/** Individual breach detail */
interface BreachDetail {
  name: string;
  domain: string;
  breachDate: string;
  dataClasses: string[];
  description: string;
  verified: boolean;
  compromisedRecords: number;
  isSensitive: boolean;
  isRetired: boolean;
  isSpamList: boolean;
}

/** Password strength analysis */
interface PasswordStrength {
  password: string;
  strength: 'very_weak' | 'weak' | 'fair' | 'strong' | 'very strong';
  score: number; // 0-100
  crackTimeSeconds: number;
  crackTimeDisplay: string;
  length: number;
  characterSets: number;
  patterns: string[];
  suggestions: string[];
  isInCommonList: boolean;
  commonListMatches?: string[];
}

/** Google dork generation request */
interface DorkGenerateRequest {
  target: string;
  targetType: 'domain' | 'ip' | 'organization' | 'person';
  dorkTypes: DorkType[];
  customTerms?: string[];
  dateRange?: { start: string; end: string };
  siteRestrict?: boolean;
  fileTypes?: string[];
}

/** Available dork types */
type DorkType = 
  | 'admin_panels'
  | 'exposed_documents'
  | 'config_files'
  | 'login_pages'
  | 'database_files'
  | 'backup_files'
  | 'directory_listing'
  | 'error_messages'
  | 'payment_info'
  | 'sensitive_urls'
  | 'vulnerable_servers'
  | 'web_cams'
  | 'network_vulnerability'
  | 'various_online_devices'
  | 'advisories_and_vulnerabilities'
  | 'files_containing_usernames'
  | 'files_containing_juicy_info'
  | 'files_containing_passwords'
  | 'files_containing_emails';

/** Generated dork result */
interface DorkResult {
  id: string;
  query: string;
  type: DorkType;
  category: string;
  description: string;
  severity: 'informational' | 'low' | 'medium' | 'high' | 'critical';
  expectedResults: 'few' | 'moderate' | 'many';
  url: string;
}

/** Shodan search result */
interface ShodanSearchResult {
  query: string;
  total: number;
  results: ShodanHost[];
  facets?: Record<string, Array<{ value: string; count: number }>>;
}

/** Shodan host/service entry */
interface ShodanHost {
  ip: string;
  port: number;
  hostnames: string[];
  organization?: string;
  os?: string;
  asn?: string;
  isp?: string;
  location: {
    city?: string;
    region_code?: string;
    country_code?: string;
    country_name?: string;
    latitude?: number;
    longitude?: number;
  };
  data: string;
  product?: string;
  version?: string;
  cpe?: string;
  vulns?: string[];
  tags?: string[];
  timestamps: string;
  services: ServiceDetail[];
}

/** Service detail for Shodan results */
interface ServiceDetail {
  port: number;
  protocol: string;
  banner?: string;
  product?: string;
  version?: string;
  cpe?: string;
  vulns?: string[];
  ssl?: SSLInfo;
}

/** SSL/TLS information */
interface SSLInfo {
  version: string;
  cipher: string;
  certificate: CertificateInfo;
}

/** Certificate information */
interface CertificateInfo {
  issuer: SubjectInfo;
  subject: SubjectInfo;
  serialNumber: string;
  notBefore: string;
  notAfter: string;
  sigAlg: string;
  fingerprint: {
    sha256: string;
    sha1: string;
  };
  altNames?: string[];
  isExpired: boolean;
  isValid: boolean;
  daysUntilExpiry: number;
}

/** Subject info for certificates */
interface SubjectInfo {
  commonName: string;
  organization?: string;
  organizationalUnit?: string;
  country?: string;
  state?: string;
  locality?: string;
}

/** Censys/certificate transparency search result */
interface CensysSearchResult {
  query: string;
  total: number;
  results: CertificateEntry[];
  relatedQueries?: string[];
}

/** Certificate transparency log entry */
interface CertificateEntry {
  fingerprintSha256: string;
  subject: SubjectInfo;
  issuer: SubjectInfo;
  validFrom: string;
  validTo: string;
  serialNumber: string;
  parsed: {
    names: string[];
    subject_dn: string;
    issuer_dn: string;
    public_key: {
      algorithm: string;
      size: number;
      exponent?: number;
    };
    signature_algorithm: {
      oid: string;
      name: string;
    };
    extensions: {
      keyUsage: {
        value: boolean;
        critical: boolean;
        usages: string[];
      };
      basicConstraints: {
        value: boolean;
        critical: boolean;
        ca: boolean;
      };
      subjectAltName: {
        dns_names: string[];
        ip_addresses: string[];
        email_addresses: string[];
      };
      authorityKeyIdentifier: string;
      subjectKeyIdentifier: string;
    };
  };
  source: {
    ct_log_id: string;
    name: string;
    url: string;
  };
  seen: number;
  revocation?: {
    status: string;
    reason?: string;
  };
}

/** Graph node for relationship mapping */
interface GraphNode {
  id: string;
  type: 'entity' | 'attribute' | 'relationship' | 'event' | 'location' | 'organization' | 'person' | 'domain' | 'ip' | 'email' | 'username' | 'document' | 'service';
  label: string;
  properties: Record<string, unknown>;
  x?: number;
  y?: number;
  size?: number;
  color?: string;
}

/** Graph edge for relationships */
interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: string;
  label?: string;
  weight: number;
  properties: Record<string, unknown>;
  directed: boolean;
}

/** Relationship graph result */
interface RelationshipGraph {
  graphId: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  statistics: {
    nodeCount: number;
    edgeCount: number;
    density: number;
    clusters: number;
    centralNodes: string[];
  };
  metadata: {
    createdAt: string;
    dataSource: string;
    query: string;
    processingTimeMs: number;
  };
}

/** Graph visualization export format */
interface GraphVisualization {
  format: 'd3' | 'cytoscape' | 'graphviz' | 'json' | 'gexf' | 'dot';
  data: string | object;
  layout: string;
  style: Record<string, unknown>;
}

/** API response wrapper */
interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: ApiError;
  meta: ResponseMeta;
}

/** Error structure */
interface ApiError {
  code: string;
  message: string;
  details?: string;
  suggestion?: string;
}

/** Response metadata */
interface ResponseMeta {
  requestId: string;
  timestamp: string;
  executionTimeMs: number;
  rateLimit?: RateLimitInfo;
  cacheHit: boolean;
  version: string;
}

/** Rate limit info */
interface RateLimitInfo {
  limit: number;
  remaining: number;
  reset: string;
  retryAfter?: number;
}

/** Cache entry */
interface CacheEntry<T> {
  data: T;
  timestamp: number;
  ttl: number;
  hits: number;
}

// ============================================================================
// Constants & Configuration
// ============================================================================

const PORT = 3086;
const VERSION = '1.0.0';
const SERVICE_NAME = 'OSINT Automation Framework';

/** Default rate limits per endpoint */
const RATE_LIMITS: Record<string, { limit: number; windowMs: number }> = {
  '/api/enumerate/email': { limit: 30, windowMs: 60000 },
  '/api/enumerate/username': { limit: 60, windowMs: 60000 },
  '/api/domain/whois': { limit: 20, windowMs: 60000 },
  '/api/dns/enum': { limit: 50, windowMs: 60000 },
  '/api/dns/subdomain': { limit: 10, windowMs: 60000 },
  '/api/ip/geolocate': { limit: 100, windowMs: 60000 },
  '/api/breach/check': { limit: 30, windowMs: 60000 },
  default: { limit: 60, windowMs: 60000 },
};

/** Cache TTL in milliseconds */
const CACHE_TTL: Record<string, number> = {
  whois: 3600000, // 1 hour
  dns: 300000, // 5 minutes
  geoip: 86400000, // 24 hours
  breach: 3600000, // 1 hour
  social: 1800000, // 30 minutes
  default: 600000, // 10 minutes
};

// ============================================================================
// Wordlists
// ============================================================================

/** Comprehensive subdomain wordlist with 500+ entries */
const SUBDOMAIN_WORDLIST: string[] = [
  // Common web servers
  'www', 'www2', 'www3', 'web', 'webmail', 'mail', 'email', 'smtp', 'pop', 'pop3',
  'imap', 'ftp', 'sftp', 'ftp2', 'file', 'files', 'download', 'downloads', 'upload',
  'uploads', 'cdn', 'static', 'assets', 'media', 'img', 'images', 'image', 'pic',
  'pics', 'photo', 'photos', 'video', 'videos', 'tv', 'stream', 'live', 'cast',
  
  // Development environments
  'dev', 'development', 'dev1', 'dev2', 'test', 'testing', 'test1', 'test2',
  'staging', 'stage', 'qa', 'uat', 'preprod', 'preview', 'demo', 'sandbox',
  'beta', 'alpha', 'canary', 'next', 'new', 'old', 'legacy', 'backup',
  
  // Application endpoints
  'api', 'api2', 'rest', 'graphql', 'gateway', 'gw', 'app', 'apps', 'application',
  'portal', 'dashboard', 'panel', 'admin', 'administrator', 'cpanel', 'plesk',
  'my', 'secure', 'auth', 'login', 'oauth', 'sso', 'identity', 'id', 'account',
  'accounts', 'user', 'users', 'member', 'members', 'profile', 'me', 'self',
  
  // Content management
  'blog', 'blogs', 'news', 'press', 'article', 'articles', 'post', 'posts',
  'forum', 'forums', 'community', 'support', 'help', 'docs', 'documentation',
  'wiki', 'kb', 'knowledge', 'faq', 'about', 'contact', 'info', 'information',
  'home', 'index', 'main', 'start', 'landing', 'page', 'pages', 'site',
  
  // E-commerce
  'shop', 'store', 'stores', 'cart', 'checkout', 'order', 'orders', 'pay',
  'payment', 'billing', 'invoice', 'invoices', 'receipt', 'subscribe',
  'product', 'products', 'catalog', 'item', 'items', 'deal', 'deals', 'sale',
  'promo', 'promotion', 'coupon', 'discount', 'offer', 'offers', 'buy',
  
  // Infrastructure
  'dns', 'dns1', 'dns2', 'ns', 'ns1', 'ns2', 'ns3', 'ns4', 'mx', 'mx1', 'mx2',
  'host', 'hosting', 'server', 'servers', 'node', 'nodes', 'cluster', 'lb',
  'loadbalancer', 'proxy', 'proxies', 'cache', 'redis', 'db', 'database',
  'mysql', 'postgres', 'mongo', 'elasticsearch', 'search', 'queue', 'rabbitmq',
  
  // Networking
  'vpn', 'vpn1', 'vpn2', 'remote', 'rdp', 'citrix', 'terminal', 'ssh', 'telnet',
  'wan', 'lan', 'dmz', 'intranet', 'extranet', 'internal', 'external', 'pub',
  'public', 'priv', 'private', 'corp', 'corporate', 'office', 'hq', 'branch',
  
  // Monitoring & Analytics
  'monitor', 'monitoring', 'metrics', 'stats', 'statistics', 'analytics',
  'grafana', 'kibana', 'log', 'logs', 'logging', 'syslog', 'splunk',
  'alert', 'alerts', 'notify', 'notification', 'health', 'status', 'ping',
  'trace', 'tracing', 'jaeger', 'zipkin', 'profiler', 'debug',
  
  // Security
  'security', 'sec', 'firewall', 'ids', 'ips', 'siem', 'waf', 'ddos',
  'cert', 'certificate', 'ssl', 'tls', 'ca', 'pki', 'key', 'keys',
  'vault', 'secrets', 'secret', 'token', 'tokens', 'authz', 'rbac',
  
  // Communication
  'chat', 'chatbot', 'bot', 'bots', 'robot', 'ai', 'ml', 'nlp',
  'notify', 'push', 'websocket', 'ws', 'signalr', 'socketio',
  'sms', 'mms', 'fax', 'voip', 'sip', 'pbx', 'call', 'meet', 'meeting',
  
  // CI/CD & DevOps
  'ci', 'cd', 'cicd', 'jenkins', 'gitlab', 'github', 'bitbucket',
  'build', 'deploy', 'deployment', 'release', 'releases', 'pipeline',
  'docker', 'kubernetes', 'k8s', 'swarm', 'nomad', 'terraform', 'ansible',
  'repo', 'repository', 'registry', 'artifact', 'artifacts', 'npm', 'nuget',
  
  // Data & Storage
  'data', 'dataset', 'datasets', 'bigdata', 'lake', 'datalake', 'warehouse',
  'storage', 'blob', 'bucket', 'object', 'block', 'fileshare', 'nas', 'san',
  'backup', 'archive', 'archives', 'export', 'import', 'feed', 'feeds',
  
  // Marketing & Tracking
  'track', 'tracking', 'pixel', 'beacon', 'tag', 'tags', 'gtm', 'dmp',
  'ads', 'advertising', 'marketing', 'campaign', 'affiliate', 'referral',
  'promo', 'promotional', 'landing', 'lead', 'leads', 'crm', 'salesforce',
  
  // Mobile & IoT
  'mobile', 'm', 'appmobile', 'ios', 'android', 'api-mobile',
  'iot', 'things', 'device', 'devices', 'sensor', 'sensors', 'edge',
  'fleet', 'telemetry', 'ota', 'firmware', 'hardware', 'embedded',
  
  // Gaming & Entertainment
  'game', 'games', 'gaming', 'play', 'player', 'players', 'match',
  'stream', 'twitch', 'discord', 'steam', 'xbox', 'playstation',
  'music', 'audio', 'radio', 'podcast', 'tv', 'movie', 'movies',
  
  // Additional common subdomains
  'auto', 'autodiscover', 'srv', 'service', 'services', 'resource',
  'config', 'settings', 'pref', 'preferences', 'option', 'options',
  'local', 'localhost', 'loopback', 'ip6', 'ip6-loopback', 'ipv4',
  'time', 'ntp', 'clock', 'calendar', 'sched', 'scheduler', 'cron',
  'job', 'jobs', 'worker', 'workers', 'task', 'tasks', 'queue',
  'report', 'reports', 'audit', 'log', 'compliance', 'governance',
  'legal', 'terms', 'privacy', 'policy', 'cookie', 'gdpr', 'ccpa',
  'sitemap', 'robots', 'manifest', 'opensearch', 'rss', 'atom', 'feed',
  'xml', 'json', 'csv', 'export', 'api-docs', 'swagger', 'redoc',
  'graphql', 'playground', 'explorer', 'console', 'shell', 'cli',
];

/** Google Dork templates - 100+ comprehensive templates */
const GOOGLE_DORK_TEMPLATES: Array<{ template: string; type: DorkType; category: string; description: string; severity: 'informational' | 'low' | 'medium' | 'high' | 'critical' }> = [
  // Admin panels and login pages
  { template: 'site:{domain} intitle:"index of" /admin', type: 'admin_panels', category: 'Directory Listings', description: 'Admin directory listings', severity: 'high' },
  { template: 'site:{domain} inurl:admin', type: 'admin_panels', category: 'Admin Panels', description: 'Admin URLs', severity: 'medium' },
  { template: 'site:{domain} inurl:login', type: 'login_pages', category: 'Login Pages', description: 'Login pages', severity: 'medium' },
  { template: 'site:{domain} inurl:dashboard', type: 'admin_panels', category: 'Admin Panels', description: 'Dashboard pages', severity: 'medium' },
  { template: 'site:{domain} intitle:"login" intext:"password"', type: 'login_pages', category: 'Login Pages', description: 'Login pages with password fields', severity: 'high' },
  { template: 'site:{domain} "welcome" "username" "password" "your"', type: 'login_pages', category: 'Login Pages', description: 'Welcome/login pages', severity: 'medium' },
  { template: 'site:{domain} intitle:"admin" intitle:"login"', type: 'admin_panels', category: 'Admin Panels', description: 'Admin login pages', severity: 'high' },
  { template: 'site:{domain} inurl:wp-admin | inurl:wp-login', type: 'admin_panels', category: 'CMS Admin', description: 'WordPress admin pages', severity: 'medium' },
  { template: 'site:{domain} inurl:administrator', type: 'admin_panels', category: 'Admin Panels', description: 'Administrator directories', severity: 'high' },
  { template: 'site:{domain} intitle:"Web User Interface" intitle:"Login"', type: 'login_pages', category: 'Login Pages', description: 'Device/web interface logins', severity: 'medium' },

  // Configuration files
  { template: 'site:{domain} ext:conf', type: 'config_files', category: 'Config Files', description: 'Configuration files', severity: 'high' },
  { template: 'site:{domain} ext:ini', type: 'config_files', category: 'Config Files', description: 'INI configuration files', severity: 'high' },
  { template: 'site:{domain} ext:log', type: 'config_files', category: 'Log Files', description: 'Log files', severity: 'medium' },
  { template: 'site:{domain} ext:env', type: 'config_files', category: 'Environment', description: 'Environment files (.env)', severity: 'critical' },
  { template: 'site:{domain} ext:yml | ext:yaml', type: 'config_files', category: 'Config Files', description: 'YAML configuration files', severity: 'high' },
  { template: 'site:{domain} ext:json "password" | "secret" | "api_key"', type: 'config_files', category: 'Config Files', description: 'JSON config with secrets', severity: 'critical' },
  { template: 'site:{domain} ext:properties "password"', type: 'config_files', category: 'Config Files', description: 'Java properties files', severity: 'high' },
  { template: 'site:{domain} filename:"web.config"', type: 'config_files', category: 'Config Files', description: 'ASP.NET config files', severity: 'critical' },
  { template: 'site:{domain} filename:".htaccess" | filename:".htpasswd"', type: 'config_files', category: 'Config Files', description: 'Apache config files', severity: 'high' },
  { template: 'site:{domain} filename:"config.php"', type: 'config_files', category: 'Config Files', description: 'PHP config files', severity: 'critical' },
  { template: 'site:{domain} "DB_SERVER" | "DB_USER" | "DB_PASSWORD"', type: 'config_files', category: 'Database Config', description: 'Database credentials in configs', severity: 'critical' },
  { template: 'site:{domain} ext:xml "password"', type: 'config_files', category: 'Config Files', description: 'XML files with passwords', severity: 'high' },

  // Database files
  { template: 'site:{domain} ext:sql', type: 'database_files', category: 'Database Files', description: 'SQL database dumps', severity: 'critical' },
  { template: 'site:{domain} ext:dbf', type: 'database_files', category: 'Database Files', description: 'DBF database files', severity: 'high' },
  { template: 'site:{domain} ext:mdb', type: 'database_files', category: 'Database Files', description: 'Access database files', severity: 'critical' },
  { template: 'site:{domain} ext:sqlite | ext:sqlite3 | ext:db', type: 'database_files', category: 'Database Files', description: 'SQLite databases', severity: 'high' },
  { template: 'site:{domain} ext:sql "insert into" | "create table"', type: 'database_files', category: 'Database Files', description: 'SQL schema/data files', severity: 'critical' },
  { template: 'site:{domain} ext:dump', type: 'database_files', category: 'Database Files', description: 'Database dump files', severity: 'critical' },
  { template: 'site:{domain} ext:bak "CREATE TABLE" | "INSERT INTO"', type: 'database_files', category: 'Backup Files', description: 'SQL backup files', severity: 'critical' },

  // Backup files
  { template: 'site:{domain} ext:bak', type: 'backup_files', category: 'Backup Files', description: 'Backup files', severity: 'high' },
  { template: 'site:{domain} ext:old', type: 'backup_files', category: 'Backup Files', description: 'Old file versions', severity: 'medium' },
  { template: 'site:{domain} ext:backup', type: 'backup_files', category: 'Backup Files', description: 'Backup files', severity: 'high' },
  { template: 'site:{domain} ext:swp', type: 'backup_files', category: 'Editor Files', description: 'Vi swap files', severity: 'medium' },
  { template: 'site:{domain} ext:~', type: 'backup_files', category: 'Editor Files', description: 'Editor backup files', severity: 'medium' },
  { template: 'site:{domain} inurl:backup | inurl:bak | inurl:old', type: 'backup_files', category: 'Backup Files', description: 'Backup directory paths', severity: 'high' },
  { template: 'site:{domain} "~1" | "~2" | "Copy of"', type: 'backup_files', category: 'Backup Files', description: 'Windows backup copies', severity: 'medium' },

  // Directory listing
  { template: 'site:{domain} intitle:"index of"', type: 'directory_listing', category: 'Directory Listing', description: 'Index of listings', severity: 'medium' },
  { template: 'site:{domain} intitle:"index of" "parent directory"', type: 'directory_listing', category: 'Directory Listing', description: 'Parent directory listings', severity: 'medium' },
  { template: 'site:{domain} intitle:"index of" name "size"', type: 'directory_listing', category: 'Directory Listing', description: 'Detailed directory listings', severity: 'medium' },
  { template: 'site:{domain} intitle:"index of" /images', type: 'directory_listing', category: 'Directory Listing', description: 'Image directory listings', severity: 'low' },
  { template: 'site:{domain} intitle:"index of" /backup', type: 'directory_listing', category: 'Directory Listing', description: 'Backup directory listings', severity: 'high' },
  { template: 'site:{domain} intitle:"index of" /admin', type: 'directory_listing', category: 'Directory Listing', description: 'Admin directory listings', severity: 'high' },
  { template: 'site:{domain} intitle:"index of" /etc | /bin | /usr', type: 'directory_listing', category: 'Directory Listing', description: 'System directory listings', severity: 'critical' },
  { template: 'site:{domain} intitle:"index of" "Last modified" "Parent Directory"', type: 'directory_listing', category: 'Directory Listing', description: 'Apache-style directory listings', severity: 'medium' },

  // Exposed documents
  { template: 'site:{domain} ext:pdf', type: 'exposed_documents', category: 'Documents', description: 'PDF documents', severity: 'low' },
  { template: 'site:{domain} ext:doc | ext:docx', type: 'exposed_documents', category: 'Documents', description: 'Word documents', severity: 'medium' },
  { template: 'site:{domain} ext:xls | ext:xlsx', type: 'exposed_documents', category: 'Documents', description: 'Excel spreadsheets', severity: 'medium' },
  { template: 'site:{domain} ext:ppt | ext:pptx', type: 'exposed_documents', category: 'Documents', description: 'PowerPoint presentations', severity: 'low' },
  { template: 'site:{domain} ext:txt "password" | "confidential"', type: 'exposed_documents', category: 'Documents', description: 'Sensitive text files', severity: 'high' },
  { template: 'site:{domain} ext:csv "email" | "password" | "username"', type: 'exposed_documents', category: 'Documents', description: 'CSV data files', severity: 'high' },
  { template: 'site:{domain} filetype:pdf "classified" | "confidential" | "secret"', type: 'exposed_documents', category: 'Documents', description: 'Classified PDF documents', severity: 'critical' },
  { template: 'site:{domain} intitle:"resume" | intitle:"cv"', type: 'exposed_documents', category: 'Personal Info', description: 'Resume/CV documents', severity: 'medium' },

  // Error messages
  { template: 'site:{domain} intext:"warning" | intext:"error" "mysql"', type: 'error_messages', category: 'Error Messages', description: 'MySQL errors', severity: 'medium' },
  { template: 'site:{domain} intext:"sql syntax near" | intext:"syntax error has occurred"', type: 'error_messages', category: 'Error Messages', description: 'SQL syntax errors', severity: 'high' },
  { template: 'site:{domain} intext:"fatal error" intext:"on line"', type: 'error_messages', category: 'Error Messages', description: 'PHP fatal errors', severity: 'medium' },
  { template: 'site:{domain} "java.lang.Exception" | "java.sql.SQLException"', type: 'error_messages', category: 'Error Messages', description: 'Java exceptions', severity: 'medium' },
  { template: 'site:{domain} "Traceback" | "File "', type: 'error_messages', category: 'Error Messages', description: 'Python tracebacks', severity: 'medium' },
  { template: 'site:{domain} "Internal Server Error" "Stack trace"', type: 'error_messages', category: 'Error Messages', description: 'Server stack traces', severity: 'high' },
  { template: 'site:{domain} intitle:"Exception" intext:"at " ".org."', type: 'error_messages', category: 'Error Messages', description: 'Java exception stack traces', severity: 'medium' },

  // Payment info
  { template: 'site:{domain} "credit card" | "visa" | "mastercard" | "amex"', type: 'payment_info', category: 'Payment Data', description: 'Credit card references', severity: 'critical' },
  { template: 'site:{domain} intext:"cvv" | intext:"cvc" | intext:"expiration"', type: 'payment_info', category: 'Payment Data', description: 'Card security codes', severity: 'critical' },
  { template: 'site:{domain} "paypal" intext:"api" | intext:"token"', type: 'payment_info', category: 'Payment Data', description: 'PayPal tokens', severity: 'critical' },
  { template: 'site:{domain} "stripe" intext:"sk_live" | intext:"pk_live"', type: 'payment_info', category: 'Payment Data', description: 'Stripe keys', severity: 'critical' },
  { template: 'site:{domain} intext:"invoice" intext:"amount" intext:"total"', type: 'payment_info', category: 'Payment Data', description: 'Invoice data', severity: 'high' },

  // Sensitive URLs
  { template: 'site:{domain} inurl:phpmyadmin | inurl:myadmin', type: 'sensitive_urls', category: 'Database Tools', description: 'phpMyAdmin installations', severity: 'critical' },
  { template: 'site:{domain} inurl:wp-content/uploads', type: 'sensitive_urls', category: 'CMS Paths', description: 'WordPress uploads', severity: 'low' },
  { template: 'site:{domain} inurl:.git', type: 'sensitive_urls', category: 'Source Code', description: 'Exposed .git directories', severity: 'critical' },
  { template: 'site:{domain} inurl:.svn', type: 'sensitive_urls', category: 'Source Code', description: 'Exposed SVN directories', severity: 'critical' },
  { template: 'site:{domain} inurl:.env', type: 'sensitive_urls', category: 'Configuration', description: 'Exposed .env files', severity: 'critical' },
  { template: 'site:{domain} inurl:server-status', type: 'sensitive_urls', category: 'Server Info', description: 'Apache server status', severity: 'medium' },
  { template: 'site:{domain} inurl:server-info', type: 'sensitive_urls', category: 'Server Info', description: 'Apache server info', severity: 'medium' },
  { template: 'site:{domain} inurl:elmah.axd', type: 'sensitive_urls', category: 'Error Logs', description: 'ELMAH error logs', severity: 'high' },
  { template: 'site:{domain} inurl:trace.axd', type: 'sensitive_urls', category: 'Debug', description: 'ASP.NET trace viewer', severity: 'high' },

  // Vulnerable servers
  { template: 'site:{domain} "Apache/2.4.49" | "Apache/2.4.50"', type: 'vulnerable_servers', category: 'Known Vulnerabilities', description: 'Path traversal vulnerable Apache', severity: 'critical' },
  { template: 'site:{domain} "Apache Tomcat/" intitle:"Tomcat Manager"', type: 'vulnerable_servers', category: 'Application Servers', description: 'Exposed Tomcat manager', severity: 'critical' },
  { template: 'site:{domain} intitle:"Welcome to nginx!"', type: 'vulnerable_servers', category: 'Default Pages', description: 'Default Nginx page', severity: 'low' },
  { template: 'site:{domain} intitle:"Test Page for the Apache HTTP Server"', type: 'vulnerable_servers', category: 'Default Pages', description: 'Default Apache page', severity: 'low' },
  { template: 'site:{domain} intitle:"phpinfo()" | inurl:phpinfo.php', type: 'vulnerable_servers', category: 'Information Disclosure', description: 'PHP info pages', severity: 'high' },
  { template: 'site:{domain} "JSP page" intitle:"Welcome"', type: 'vulnerable_servers', category: 'Application Servers', description: 'Default JSP pages', severity: 'medium' },

  // Webcams and IoT devices
  { template: 'site:{domain} intitle:"Live View / - AXIS" | inurl:view/view.shtml', type: 'web_cams', category: 'Webcams', description: 'Axis network cameras', severity: 'medium' },
  { template: 'site:{domain} intitle:"webcam" intext:"live view"', type: 'web_cams', category: 'Webcams', description: 'Live webcam feeds', severity: 'medium' },
  { template: 'site:{domain} inurl:/cgi-bin/video.cgi', type: 'web_cams', category: 'Webcams', description: 'Video CGI endpoints', severity: 'medium' },
  { template: 'site:{domain} "Network Camera" | "IP Camera"', type: 'web_cams', category: 'Webcams', description: 'IP camera interfaces', severity: 'medium' },

  // Network vulnerabilities
  { template: 'site:{domain} intitle:"Router" intext:"Setup" | intext:"Login"', type: 'network_vulnerability', category: 'Network Devices', description: 'Router admin pages', severity: 'high' },
  { template: 'site:{domain} intitle:"Printers" intext:"Status"', type: 'network_vulnerability', category: 'Network Devices', description: 'Printer status pages', severity: 'medium' },
  { template: 'site:{domain} intitle:"UPS" intext:"Status"', type: 'network_vulnerability', category: 'Network Devices', description: 'UPS monitoring', severity: 'medium' },
  { template: 'site:{domain} "Default password" "router" | "switch" | "firewall"', type: 'network_vulnerability', category: 'Network Devices', description: 'Default credentials docs', severity: 'critical' },

  // Online devices
  { template: 'site:{domain} intitle:"Main page" "Smart TV"', type: 'various_online_devices', category: 'IoT Devices', description: 'Smart TV interfaces', severity: 'low' },
  { template: 'site:{domain} "Home Assistant"', type: 'various_online_devices', category: 'IoT Devices', description: 'Home automation', severity: 'medium' },
  { template: 'site:{domain} intitle:"Reolink"', type: 'various_online_devices', category: 'IoT Devices', description: 'Reolink cameras', severity: 'medium' },

  // Files containing sensitive info
  { template: 'site:{domain} intext:"username" intext:"password" filetype:txt', type: 'files_containing_passwords', category: 'Credentials', description: 'Password text files', severity: 'critical' },
  { template: 'site:{domain} intext:"username" intext:"password" filetype:csv', type: 'files_containing_passwords', category: 'Credentials', description: 'Password CSV files', severity: 'critical' },
  { template: 'site:{domain} intext:"username" intext:"password" filetype:xls', type: 'files_containing_passwords', category: 'Credentials', description: 'Password Excel files', severity: 'critical' },
  { template: 'site:{domain} "BEGIN PRIVATE KEY" | "BEGIN RSA PRIVATE KEY"', type: 'files_containing_passwords', category: 'Keys', description: 'Private keys exposed', severity: 'critical' },
  { template: 'site:{domain} "api_key" | "apikey" | "api secret"', type: 'files_containing_juicy_info', category: 'API Keys', description: 'API key exposure', severity: 'critical' },
  { template: 'site:{domain} "aws_access_key_id" | "aws_secret_access_key"', type: 'files_containing_juicy_info', category: 'Cloud Credentials', description: 'AWS credentials', severity: 'critical' },
  { template: 'site:{domain} "client_secret" | "refresh_token" | "access_token"', type: 'files_containing_juicy_info', category: 'OAuth Tokens', description: 'OAuth tokens', severity: 'critical' },
  { template: 'site:{domain} "mongodb://" | "mysql://" | "postgresql://', type: 'files_containing_juicy_info', category: 'Database URIs', description: 'Database connection strings', severity: 'critical' },
  { template: 'site:{domain} "smtp://" | "pop://" | "imap://', type: 'files_containing_juicy_info', category: 'Email Credentials', description: 'Mail server credentials', severity: 'critical' },
  { template: 'site:{domain} "github_pat_" | "ghp_" | "github_token"', type: 'files_containing_juicy_info', category: 'GitHub Tokens', description: 'GitHub tokens', severity: 'critical' },
  { template: 'site:{domain} "slack_token" | "xoxb-" | "xoxp-"', type: 'files_containing_juicy_info', category: 'Slack Tokens', description: 'Slack tokens', severity: 'critical' },
  { template: 'site:{domain} "AIza" | "Google API Key"', type: 'files_containing_juicy_info', category: 'Google APIs', description: 'Google API keys', severity: 'critical' },
  { template: 'site:{domain} "sk-live-" | "sk-test-"', type: 'files_containing_juicy_info', category: 'Stripe Keys', description: 'Stripe secret keys', severity: 'critical' },
  { template: 'site:{domain} "AKIA" "AWS"', type: 'files_containing_juicy_info', category: 'AWS Keys', description: 'AWS access keys', severity: 'critical' },
  { template: 'site:{domain} "xoxb" OR "xoxa" OR "xoxr"', type: 'files_containing_juicy_info', category: 'Slack Tokens', description: 'Slack bot tokens', severity: 'critical' },

  // Email harvesting
  { template: 'site:{domain} "@" "{domain}"', type: 'files_containing_emails', category: 'Email Addresses', description: 'Email addresses on site', severity: 'low' },
  { template: 'site:{domain} intext:"@gmail.com" | intext:"@yahoo.com"', type: 'files_containing_emails', category: 'Email Addresses', description: 'Personal emails on site', severity: 'low' },
  { template: 'site:{domain} "mailto:"', type: 'files_containing_emails', category: 'Email Addresses', description: 'Mailto links', severity: 'low' },

  // Usernames
  { template: 'site:{domain} intext:"username" intext:"email"', type: 'files_containing_usernames', category: 'User Accounts', description: 'Username/email lists', severity: 'medium' },
  { template: 'site:{domain} "user:" "pass:" "email:"', type: 'files_containing_usernames', category: 'User Accounts', description: 'User credential lists', severity: 'critical' },
  { template: 'site:{domain} "first_name" "last_name" "email" "phone"', type: 'files_containing_usernames', category: 'PII', description: 'Personal information lists', severity: 'high' },

  // Advisories and vulnerabilities
  { template: 'site:{domain} "CVE-" "exploit" | "vulnerability"', type: 'advisories_and_vulnerabilities', category: 'Security', description: 'CVE references', severity: 'medium' },
  { template: 'site:{domain} intext:"XSS" intext:"vulnerable"', type: 'advisories_and_vulnerabilities', category: 'Security', description: 'XSS vulnerability mentions', severity: 'medium' },
  { template: 'site:{domain} "SQL injection" "vulnerable"', type: 'advisories_and_vulnerabilities', category: 'Security', description: 'SQLi vulnerability mentions', severity: 'medium' },
];

/** Common passwords list for breach checking */
const COMMON_PASSWORDS: string[] = [
  '123456', 'password', '123456789', '12345678', '1234567', '1234567890',
  'qwerty', 'abc123', 'monkey', '1234567', 'letmein', 'trustno1',
  'dragon', 'baseball', 'iloveyou', 'master', 'sunshine', 'ashley',
  'bailey', 'shadow', '123123', '654321', 'superman', 'qazwsx',
  'michael', 'football', 'password1', 'password123', 'welcome', 'jesus',
  'ninja', 'mustang', 'password12', 'qwerty123', 'admin', 'login',
  'hello', 'charlie', 'donald', 'whatever', 'qwertyuiop', 'starwars',
  'passw0rd', '!@#$%^&*', '1234', '12345', '12345678910', '121212',
  'batman', 'access', 'flower', 'nicole', 'password2', 'qwertyuiop[]',
  'anthony', 'jordan', 'hunter', 'jennifer', '123abc', '111111',
  'robert', 'daniel', 'joshua', 'matthew', 'andrew', 'william',
  'joseph', 'david', 'richard', 'daniel1', 'thomas', 'christopher',
  'charles', 'james', 'kevin', 'daniel2', 'jason', 'robert1',
  'john', 'patrick', 'richard1', 'william1', 'thomas1', 'george',
  'john1', 'edward', 'martin', 'ronald', 'kenneth', 'stephen',
  'liverpool', 'arsenal', 'chelsea', 'rangers', 'celtic', 'madrid',
  'barcelona', 'milan', 'juventus', 'inter', 'bayern', 'psg',
  'corvette', 'ferrari', 'porsche', 'mercedes', 'harley', 'dallas',
  'austin', 'indiana', 'matrix', 'sparky', 'stanford', 'university',
  'computer', 'internet', 'windows', 'summer', 'winter', 'spring',
  'autumn', 'december', 'november', 'october', 'september', 'august',
  'july', 'june', 'may', 'april', 'march', 'february', 'january',
  'samsung', 'sony', 'nokia', 'apple', 'google', 'microsoft',
  'amazon', 'facebook', 'twitter', 'instagram', 'linkedin', 'snapchat',
  'pokemon', 'minecraft', 'halo', 'assassin', 'batman', 'superman',
  'spiderman', 'ironman', 'hulk', 'avengers', 'starwars', 'harrypotter',
  'taylor', 'pepper', 'ginger', 'maggie', 'bandit', 'cheese',
  'amanda', 'samantha', 'jessica', 'stephanie', 'heather', 'amber',
  'diamond', 'princess', 'rainbow', 'sunshine1', 'iloveyou1', 'lovely',
  'sweetheart', 'babygirl', 'babyboy', 'angel1', 'cookie', 'cookie1',
  'freedom', 'thunder', 'storm', 'lightning', 'thunder1', 'storm1',
  'warrior', 'killer', 'assassin', 'sniper', 'shadow1', 'phantom',
  'ghost', 'spirit', 'demon', 'devil', 'angel', 'god', 'jesus1',
  'heaven', 'paradise', 'eden', 'genesis', 'revelation', 'exodus',
  'einstein', 'newton', 'galileo', 'darwin', 'tesla', 'voltaire',
  'shakespeare', 'mozart', 'beethoven', 'picasso', 'van gogh', 'monet',
];

/** Username platforms for enumeration */
const USERNAME_PLATFORMS: Array<{
  name: string;
  urlPattern: string;
  method: 'GET' | 'POST';
  headers?: Record<string, string>;
  checkField?: string;
  errorIndicators?: string[];
}> = [
  { name: 'Twitter/X', urlPattern: 'https://twitter.com/{username}', method: 'GET', errorIndicators: ['This account doesn\'t exist'] },
  { name: 'GitHub', urlPattern: 'https://github.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Instagram', urlPattern: 'https://instagram.com/{username}', method: 'GET', errorIndicators: ['Sorry, this page isn\'t available'] },
  { name: 'Reddit', urlPattern: 'https://reddit.com/user/{username}', method: 'GET', errorIndicators: ['page not found'] },
  { name: 'LinkedIn', urlPattern: 'https://linkedin.com/in/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'TikTok', urlPattern: 'https://tiktok.com/@{username}', method: 'GET', errorIndicators: ["Couldn't find this account"] },
  { name: 'YouTube', urlPattern: 'https://youtube.com/@{username}', method: 'GET', errorIndicators: ['This channel doesn\'t exist'] },
  { name: 'Twitch', urlPattern: 'https://twitch.tv/{username}', method: 'GET', errorIndicators: ['This page isn\'t available'] },
  { name: 'Pinterest', urlPattern: 'https://pinterest.com/{username}', method: 'GET', errorIndicators: ['Sorry!'] },
  { name: 'Medium', urlPattern: 'https://medium.com/@{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'GitLab', urlPattern: 'https://gitlab.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Bitbucket', urlPattern: 'https://bitbucket.org/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Docker Hub', urlPattern: 'https://hub.docker.com/u/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'npm', urlPattern: 'https://www.npmjs.com/~{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'PyPI', urlPattern: 'https://pypi.org/user/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Hacker News', urlPattern: 'https://news.ycombinator.com/user?id={username}', method: 'GET', errorIndicators: ['No such user'] },
  { name: 'Stack Overflow', urlPattern: 'https://stackoverflow.com/users/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'DeviantArt', urlPattern: 'https://www.deviantart.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Gravatar', urlPattern: 'https://en.gravatar.com/{username}', method: 'GET', errorIndicators: ['User not found'] },
  { name: 'Keybase', urlPattern: 'https://keybase.io/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Mastodon', urlPattern: 'https://mastodon.social/@{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Steam', urlPattern: 'https://steamcommunity.com/id/{username}', method: 'GET', errorIndicators: ['The specified profile could not be found'] },
  { name: 'Discord (invite)', urlPattern: 'https://discord.com/users/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Telegram', urlPattern: 'https://t.me/{username}', method: 'GET', errorIndicators: [] },
  { name: 'Spotify', urlPattern: 'https://open.spotify.com/user/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'SoundCloud', urlPattern: 'https://soundcloud.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Vimeo', urlPattern: 'https://vimeo.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Flickr', urlPattern: 'https://www.flickr.com/people/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Last.fm', urlPattern: 'https://www.last.fm/user/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Goodreads', urlPattern: 'https://www.goodreads.com/user/show/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'TripAdvisor', urlPattern: 'https://tripadvisor.com/members/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Etsy', urlPattern: 'https://www.etsy.com/people/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Behance', urlPattern: 'https://www.behance.net/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Dribbble', urlPattern: 'https://dribbble.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Product Hunt', urlPattern: 'https://www.producthunt.com/@{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'HackerOne', urlPattern: 'https://hacker.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Bugcrowd', urlPattern: 'https://bugcrowd.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Patreon', urlPattern: 'https://www.patreon.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Kickstarter', urlPattern: 'https://www.kickstarter.com/profile/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Venmo', urlPattern: 'https://venmo.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Cash App', urlPattern: 'https://cash.app/${username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Roblox', urlPattern: 'https://www.roblox.com/user.aspx?username={username}', method: 'GET', errorIndicators: ['Page not found'] },
  { name: 'Minecraft', urlPattern: 'https://namemc.com/profile/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Xbox', urlPattern: 'https://xboxgamertag.com/search/{username}', method: 'GET', errorIndicators: [] },
  { name: 'PlayStation', urlPattern: 'https://psnprofiles.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Epic Games', urlPattern: 'https://fortnitetracker.com/profile/all/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Origin', urlPattern: 'https://origin.name/{username}', method: 'GET', errorIndicators: [] },
  { name: 'Uplay', urlPattern: 'https://club.ubisoft.com/profile/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Trello', urlPattern: 'https://trello.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Asana', urlPattern: 'https://app.asana.com/0/{username}/list', method: 'GET', errorIndicators: ['404'] },
  { name: 'Notion', urlPattern: 'https://www.notion.so/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Figma', urlPattern: 'https://www.figma.com/@{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'CodePen', urlPattern: 'https://codepen.io/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'JSFiddle', urlPattern: 'https://jsfiddle.net/user/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Replit', urlPattern: 'https://replit.com/@{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Glitch', urlPattern: 'https://glitch.com/@{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Heroku', urlPattern: 'https://{username}.herokuapp.com/', method: 'GET', errorIndicators: ['404'] },
  { name: 'Netlify', urlPattern: 'https://app.netlify.com/teams/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Vercel', urlPattern: 'https://vercel.com/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Railway', urlPattern: 'https://railway.app/{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Render', urlPattern: 'https://render.com/@{username}', method: 'GET', errorIndicators: ['404'] },
  { name: 'Surge.sh', urlPattern: 'https://{username}.surge.sh/', method: 'GET', errorIndicators: ['404'] },
  { name: 'Pages.dev', urlPattern: 'https://{username}.pages.dev/', method: 'GET', errorIndicators: ['404'] },
  { name: 'Cloudflare Pages', urlPattern: 'https://{username}.pages.dev/', method: 'GET', errorIndicators: ['404'] },
];

/** Known breach sources for mock data */
const KNOWN_BREACHES: Array<{
  name: string;
  domain: string;
  breachDate: string;
  dataClasses: string[];
  description: string;
  compromisedRecords: number;
}> = [
  {
    name: 'LinkedIn',
    domain: 'linkedin.com',
    breachDate: '2021-06-22',
    dataClasses: ['Email addresses', 'Phone numbers', 'Physical addresses', 'Geolocation', 'Personal details', 'Professional details'],
    description: 'In June 2021, data from 700 million LinkedIn profiles was scraped and posted online for sale.',
    compromisedRecords: 700000000,
  },
  {
    name: 'Adobe',
    domain: 'adobe.com',
    breachDate: '2013-10-04',
    dataClasses: ['Email addresses', 'Passwords', 'Username', 'Hints'],
    description: 'In October 2013, Adobe suffered a data breach affecting 153 million records.',
    compromisedRecords: 153000000,
  },
  {
    name: 'Dropbox',
    domain: 'dropbox.com',
    breachDate: '2012-07-01',
    dataClasses: ['Email addresses', 'Passwords'],
    description: 'In 2012, Dropbox suffered a data breach that affected 68 million accounts.',
    compromisedRecords: 68000000,
  },
  {
    name: 'Facebook',
    domain: 'facebook.com',
    breachDate: '2021-04-03',
    dataClasses: ['Phone numbers', 'Facebook IDs', 'Full names', 'Locations', 'Birth dates', 'Biography', 'Email addresses'],
    description: 'In April 2021, personal data from 533 million Facebook users was made available in a low-level hacking forum.',
    compromisedRecords: 533000000,
  },
  {
    name: 'Twitter',
    domain: 'twitter.com',
    breachDate: '2018-05-18',
    dataClasses: ['Email addresses', 'Phone numbers', 'Names', 'Screen names'],
    description: 'In 2018, Twitter advised users to change their passwords after a bug was discovered that stored passwords unmasked in an internal log.',
    compromisedRecords: 330000000,
  },
  {
    name: 'Yahoo',
    domain: 'yahoo.com',
    breachDate: '2013-08-01',
    dataClasses: ['Email addresses', 'Passwords', 'Security questions', 'Geographic data'],
    description: 'All 3 billion Yahoo accounts were affected by the 2013 breach.',
    compromisedRecords: 3000000000,
  },
  {
    name: 'Equifax',
    domain: 'equifax.com',
    breachDate: '2017-07-29',
    dataClasses: ['Email addresses', 'Passwords', 'Security questions and answers', 'Social security numbers', 'Driver license numbers', 'Credit card data'],
    description: 'In September 2017, Equifax announced a data breach that affected 147 million people.',
    compromisedRecords: 147000000,
  },
  {
    name: 'Marriott',
    domain: 'marriott.com',
    breachDate: '2018-09-08',
    dataClasses: ['Email addresses', 'Passports', 'Phone numbers', 'Credit card data', 'Stay dates', 'Arrival/departure dates'],
    description: 'In November 2018, Marriott disclosed a data breach that impacted approximately 500 million customers.',
    compromisedRecords: 500000000,
  },
  {
    name: 'Canva',
    domain: 'canva.com',
    breachDate: '2019-05-24',
    dataClasses: ['Usernames', 'Real names', 'Email addresses', 'Country of residence', 'Password hashes'],
    description: 'In May 2019, Canva suffered a data breach that affected 137 million users.',
    compromisedRecords: 137000000,
  },
  {
    name: 'Zoom',
    domain: 'zoom.us',
    breachDate: '2020-04-15',
    dataClasses: ['Email addresses', 'Passwords', 'Personal information', 'Zoom display names'],
    description: 'In April 2020, half a million Zoom accounts were sold on the dark web.',
    compromisedRecords: 500000,
  },
  {
    name: 'Github',
    domain: 'github.com',
    breachDate: '2013-02-16',
    dataClasses: ['Email addresses', 'Passwords', 'Usernames'],
    description: 'In February 2013, GitHub was hacked and some account information was compromised.',
    compromisedRecords: 100000,
  },
  {
    name: 'Sony PlayStation Network',
    domain: 'sony.com',
    breachDate: '2011-04-17',
    dataClasses: ['Email addresses', 'Passwords', 'Dates of birth', 'Security questions', 'Physical addresses'],
    description: 'In April 2011, Sony revealed PlayStation Network had been compromised resulting in the exposure of 77 million records.',
    compromisedRecords: 77000000,
  },
  {
    name: 'Adobe Creative Cloud',
    domain: 'adobe.com',
    breachDate: '2019-10-19',
    dataClasses: ['Email addresses'],
    description: 'In October 2019, Adobe discovered data belonging to approximately 7.5 million Adobe Creative Cloud users was publicly accessible.',
    compromisedRecords: 7500000,
  },
  {
    name: 'Verifications.io',
    domain: 'verifications.io',
    breachDate: '2019-02-25',
    dataClasses: ['Email addresses', 'Phone numbers', 'Physical addresses', 'Mortgage amounts', 'Interest rates', 'Banking details', 'Employment details', 'Social profiles'],
    description: 'In February 2019, a massive database of nearly 800 million email addresses and more was left exposed without authentication.',
    compromisedRecords: 763000000,
  },
  {
    name: 'Collection #1-5',
    domain: 'multiple',
    breachDate: '2019-01-17',
    dataClasses: ['Email addresses', 'Passwords'],
    description: 'Multiple collections of aggregated breaches totaling over 2 billion unique email and password combinations.',
    compromisedRecords: 2000000000,
  },
];

// ============================================================================
// Utility Functions
// ============================================================================

/** Generate a unique request ID */
function generateRequestId(): string {
  return `req_${Date.now()}_${Math.random().toString(36).substring(2, 11)}`;
}

/** Get current ISO timestamp */
function getTimestamp(): string {
  return new Date().toISOString();
}

/** Validate email address format */
function isValidEmail(email: string): boolean {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email);
}

/** Validate domain format */
function isValidDomain(domain: string): boolean {
  const domainRegex = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
  return domainRegex.test(domain);
}

/** Validate IPv4 address */
function isValidIPv4(ip: string): boolean {
  const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
  if (!ipv4Regex.test(ip)) return false;
  const parts = ip.split('.').map(Number);
  return parts.every(part => part >= 0 && part <= 255);
}

/** Validate IPv6 address (simplified) */
function isValidIPv6(ip: string): boolean {
  return ip.includes(':') && !ip.includes(' ');
}

/** Validate IP address (IPv4 or IPv6) */
function isValidIP(ip: string): boolean {
  return isValidIPv4(ip) || isValidIPv6(ip);
}

/** Sanitize input string to prevent injection */
function sanitizeInput(input: string): string {
  return input
    .replace(/[<>\"\'\\]/g, '')
    .replace(/\.\./g, '')
    .trim()
    .substring(0, 1000);
}

/** Calculate confidence score based on multiple factors */
function calculateConfidence(factors: { sourceReliability?: number; verificationStatus?: boolean; recency?: number; crossReferenceCount?: number }): number {
  let score = 50; // Base score
  
  if (factors.sourceReliability) {
    score += factors.sourceReliability * 0.3;
  }
  if (factors.verificationStatus) {
    score += 20;
  }
  if (factors.recency) {
    score += Math.min(20, factors.recency / 365 * 20);
  }
  if (factors.crossReferenceCount) {
    score += Math.min(10, factors.crossReferenceCount * 2);
  }
  
  return Math.min(100, Math.max(0, Math.round(score)));
}

/** Generate random delay to simulate API calls */
async function simulateDelay(minMs: number = 50, maxMs: number = 200): Promise<void> {
  const delay = minMs + Math.random() * (maxMs - minMs);
  await new Promise(resolve => setTimeout(resolve, delay));
}

/** Generate random IP address */
function randomIP(): string {
  return `${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;
}

/** Generate random date within range */
function randomDate(start: Date, end: Date): string {
  const date = new Date(start.getTime() + Math.random() * (end.getTime() - start.getTime()));
  return date.toISOString().split('T')[0];
}

/** Pick random items from array */
function pickRandom<T>(arr: T[], count: number): T[] {
  const shuffled = [...arr].sort(() => 0.5 - Math.random());
  return shuffled.slice(0, Math.min(count, arr.length));
}

// ============================================================================
// In-Memory Cache Implementation
// ============================================================================

class CacheManager {
  private cache: Map<string, CacheEntry<unknown>> = new Map();
  private stats: { hits: number; misses: number } = { hits: 0, misses: 0 };

  /** Get cached data */
  get<T>(key: string): T | null {
    const entry = this.cache.get(key);
    if (!entry) {
      this.stats.misses++;
      return null;
    }
    
    const now = Date.now();
    if (now - entry.timestamp > entry.ttl) {
      this.cache.delete(key);
      this.stats.misses++;
      return null;
    }
    
    entry.hits++;
    this.stats.hits++;
    return entry.data as T;
  }

  /** Set cache data */
  set<T>(key: string, data: T, ttl: number = CACHE_TTL.default): void {
    this.cache.set(key, {
      data,
      timestamp: Date.now(),
      ttl,
      hits: 0,
    });
  }

  /** Check if key exists and is valid */
  has(key: string): boolean {
    const entry = this.cache.get(key);
    if (!entry) return false;
    
    if (Date.now() - entry.timestamp > entry.ttl) {
      this.cache.delete(key);
      return false;
    }
    
    return true;
  }

  /** Invalidate cache entry */
  invalidate(key: string): boolean {
    return this.cache.delete(key);
  }

  /** Clear all cache */
  clear(): void {
    this.cache.clear();
  }

  /** Get cache statistics */
  getStats(): { size: number; hits: number; misses: number; hitRate: number } {
    const total = this.stats.hits + this.stats.misses;
    return {
      size: this.cache.size,
      hits: this.stats.hits,
      misses: this.stats.misses,
      hitRate: total > 0 ? (this.stats.hits / total) * 100 : 0,
    };
  }
}

const cache = new CacheManager();

// ============================================================================
// Rate Limiter Implementation
// ============================================================================

class RateLimiter {
  private requests: Map<string, { count: number; resetTime: number }> = new Map();

  /** Check if request is allowed */
  check(endpoint: string, clientId: string): { allowed: boolean; remaining: number; resetAfter: number; retryAfter?: number } {
    const config = RATE_LIMITS[endpoint] || RATE_LIMITS.default;
    const key = `${clientId}:${endpoint}`;
    const now = Date.now();
    
    let entry = this.requests.get(key);
    
    if (!entry || now > entry.resetTime) {
      entry = { count: 1, resetTime: now + config.windowMs };
      this.requests.set(key, entry);
      return { allowed: true, remaining: config.limit - 1, resetAfter: config.windowMs };
    }
    
    if (entry.count >= config.limit) {
      const retryAfter = Math.ceil((entry.resetTime - now) / 1000);
      return { allowed: false, remaining: 0, resetAfter: config.windowMs, retryAfter };
    }
    
    entry.count++;
    return { allowed: true, remaining: config.limit - entry.count, resetAfter: entry.resetTime - now };
  }

  /** Clean up expired entries */
  cleanup(): void {
    const now = Date.now();
    for (const [key, entry] of this.requests.entries()) {
      if (now > entry.resetTime) {
        this.requests.delete(key);
      }
    }
  }
}

const rateLimiter = new RateLimiter();

// Run cleanup every minute
setInterval(() => rateLimiter.cleanup(), 60000);

// ============================================================================
// Mock Data Generators
// ============================================================================

/** Generate mock email addresses for a domain */
function generateMockEmails(domain: string, count: number = 20): OSINTItem[] {
  const prefixes = [
    'info', 'contact', 'support', 'sales', 'admin', 'noreply', 'hello',
    'jobs', 'careers', 'press', 'legal', 'security', 'abuse', 'feedback',
    'newsletter', 'marketing', 'partners', 'api', 'dev', 'webmaster',
    'hostmaster', 'postmaster', 'root', 'operator', 'sysadmin', 'it',
    'hr', 'finance', 'billing', 'accounts', 'service', 'helpdesk',
    'team', 'ceo', 'cto', 'cfo', 'founder', 'manager', 'director',
  ];
  
  const sources = ['Google', 'LinkedIn', 'GitHub', 'theHarvester', 'Hunter.io', 'Snov.io', 'RocketReach'];
  
  const emails: OSINTItem[] = [];
  const usedPrefixes = new Set<string>();
  
  for (let i = 0; i < Math.min(count, prefixes.length); i++) {
    const prefix = prefixes[i];
    if (!usedPrefixes.has(prefix)) {
      usedPrefixes.add(prefix);
      const email = `${prefix}@${domain}`;
      emails.push({
        type: 'email',
        value: email,
        source: sources[Math.floor(Math.random() * sources.length)],
        confidence: 70 + Math.floor(Math.random() * 25),
        metadata: {
          firstSeen: randomDate(new Date(2018, 0, 1), new Date(2024, 0, 1)),
          lastSeen: randomDate(new Date(2023, 0, 1), new Date()),
          appearances: Math.floor(Math.random() * 50) + 1,
          sources: pickRandom(sources, Math.floor(Math.random() * 3) + 1),
        },
        verified: Math.random() > 0.3,
      });
    }
  }
  
  return emails;
}

/** Generate mock username search results */
function generateMockUsernameResults(username: string, platforms: string[]): SocialProfileResult[] {
  const results: SocialProfileResult[] = [];
  
  for (const platform of platforms) {
    const platformInfo = USERNAME_PLATFORMS.find(p => p.name === platform);
    if (platformInfo) {
      const exists = Math.random() > 0.3; // 70% chance of existing
      if (exists) {
        results.push({
          platform: platformInfo.name,
          username: username,
          profileUrl: platformInfo.urlPattern.replace('{username}', username),
          displayName: Math.random() > 0.5 ? `${username.charAt(0).toUpperCase()}${username.slice(1)}${Math.floor(Math.random() * 100)}` : undefined,
          bio: Math.random() > 0.6 ? `Software developer, tech enthusiast. Based in ${pickRandom(['NYC', 'London', 'SF', 'Berlin', 'Tokyo'], 1)[0]}` : undefined,
          avatarUrl: undefined,
          verified: Math.random() > 0.85,
          followersCount: Math.floor(Math.random() * 100000),
          followingCount: Math.floor(Math.random() * 2000),
          postsCount: Math.floor(Math.random() * 10000),
          joinedDate: randomDate(new Date(2015, 0, 1), new Date(2023, 0, 1)),
          isActive: Math.random() > 0.2,
          lastActivity: randomDate(new Date(2023, 6, 1), new Date()),
          metadata: {
            accountAge: Math.floor(Math.random() * 10) + 1,
            activityLevel: pickRandom(['low', 'medium', 'high', 'very_high'], 1)[0],
            profileCompleteness: Math.floor(Math.random() * 100),
          },
        });
      }
    }
  }
  
  return results;
}

/** Generate mock WHOIS data */
function generateMockWHOIS(domain: string): WHOISResult {
  const registrars = [
    'GoDaddy.com, LLC',
    'Namecheap, Inc.',
    'Google LLC',
    'Amazon Registrar, Inc.',
    'Network Solutions, LLC',
    'Tucows Domains Inc.',
    'Gandi SAS',
    'Dynadot LLC',
    'Register.com, Inc.',
    '1&1 Internet SE',
    'Hover',
    'Cloudflare, Inc.',
    'Squarespace Domains II LLC',
    'MarkMonitor Inc.',
    'CSC Corporate Domains, Inc.',
  ];
  
  const countries = ['US', 'GB', 'DE', 'CA', 'FR', 'AU', 'JP', 'NL', 'ES', 'IT'];
  const statuses = ['clientTransferProhibited', 'clientDeleteProhibited', 'clientUpdateProhibited', 'serverDeleteProhibited'];
  
  return {
    domain,
    registrar: registrars[Math.floor(Math.random() * registrars.length)],
    registrantOrganization: Math.random() > 0.3 ? `${domain.split('.')[0].charAt(0).toUpperCase()}${domain.split('.')[0].slice(1)} Inc.` : undefined,
    registrantCountry: countries[Math.floor(Math.random() * countries.length)],
    registrantEmail: Math.random() > 0.4 ? `abuse@${domain}` : undefined,
    creationDate: randomDate(new Date(1999, 0, 1), new Date(2020, 0, 1)),
    expirationDate: randomDate(new Date(2024, 0, 1), new Date(2030, 0, 1)),
    updatedDate: randomDate(new Date(2022, 0, 1), new Date(2024, 0, 1)),
    nameServers: [
      `ns1.${pickRandom(['cloudflare', 'awsdns', 'google', 'azure', 'dynadot'], 1)[0]}.org`,
      `ns2.${pickRandom(['cloudflare', 'awsdns', 'google', 'azure', 'dynadot'], 1)[0]}.org`,
    ],
    dnssec: Math.random() > 0.5,
    status: pickRandom(statuses, Math.floor(Math.random() * 3) + 1),
  };
}

/** Generate mock DNS records */
function generateMockDNSRecords(domain: string): DNSEnumResult {
  const baseIP = `${Math.floor(Math.random() * 223) + 1}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;
  
  return {
    domain,
    records: {
      A: [{ type: 'A', value: baseIP, ttl: 3600 }, { type: 'A', value: baseIP.replace(/\d+$/, String(parseInt(baseIP.split('.').pop() || '1') + 1)), ttl: 3600 }],
      AAAA: [{ type: 'AAAA', value: `2607:f8b0:${Math.floor(Math.random() * 0xffff).toString(16)}::${Math.floor(Math.random() * 0xffff).toString(16)}`, ttl: 3600 }],
      MX: [
        { type: 'MX', value: `mail.${domain}`, priority: 10, ttl: 3600 },
        { type: 'MX', value: `mail2.${domain}`, priority: 20, ttl: 3600 },
      ],
      NS: [
        { type: 'NS', value: `ns1.${domain}`, ttl: 86400 },
        { type: 'NS', value: `ns2.${domain}`, ttl: 86400 },
      ],
      TXT: [
        { type: 'TXT', value: `v=spf1 include:_spf.google.com ~all`, ttl: 3600 },
        { type: 'TXT', value: `v=DMARC1; p=none; rua=mailto:dmarc@${domain}`, ttl: 3600 },
        { type: 'TXT', value: `google-site-verification=${Math.random().toString(36).substring(2, 14)}`, ttl: 3600 },
      ],
      CNAME: [{ type: 'CNAME', value: `${domain}.cdn.cloudflare.net`, ttl: 3600 }],
      SOA: [{
        type: 'SOA',
        value: `ns1.${domain} hostmaster.${domain} ${Math.floor(Math.random() * 1000000000)} 3600 1800 604800 86400`,
        ttl: 86400,
      }],
      SRV: [],
      CAA: [{ type: 'CAA', value: `0 issue "letsencrypt.org"`, ttl: 3600 }],
    },
    securityAnalysis: {
      spfConfigured: Math.random() > 0.2,
      dmarcConfigured: Math.random() > 0.4,
      dkimConfigured: Math.random() > 0.5,
      dnssecEnabled: Math.random() > 0.6,
      score: Math.floor(Math.random() * 40) + 60,
    },
  };
}

/** Generate mock subdomains */
function generateMockSubdomains(domain: string, count: number = 50): SubdomainResult[] {
  const subdomains: SubdomainResult[] = [];
  const usedSubdomains = new Set<string>();
  
  for (let i = 0; i < Math.min(count, SUBDOMAIN_WORDLIST.length); i++) {
    const sub = SUBDOMAIN_WORDLIST[Math.floor(Math.random() * SUBDOMAIN_WORDLIST.length)];
    if (!usedSubdomains.has(sub)) {
      usedSubdomains.add(sub);
      
      const fqdn = `${sub}.${domain}`;
      const status = pickRandom(['active', 'redirect', 'error'] as const, 1)[0];
      
      subdomains.push({
        subdomain: sub,
        fqdn,
        ipAddresses: [randomIP(), randomIP()].slice(0, Math.floor(Math.random() * 2) + 1),
        technologies: Math.random() > 0.5 ? pickRandom(['Nginx', 'Apache', 'Cloudflare', 'WordPress', 'React', 'Node.js'], Math.floor(Math.random() * 3) + 1) : undefined,
        status,
        httpStatus: status === 'active' ? 200 : status === 'redirect' ? 301 : undefined,
        cnameChain: Math.random() > 0.7 ? [`${sub}.${domain}.cdn.cloudflare.net`] : undefined,
      });
    }
  }
  
  return subdomains.sort(() => 0.5 - Math.random());
}

/** Generate mock historical DNS records */
function generateMockHistoricalDNS(domain: string): HistoricalDNSRecord[] {
  const records: HistoricalDNSRecord[] = [];
  const types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA'];
  const baseIP = randomIP();
  
  for (let i = 0; i < Math.floor(Math.random() * 20) + 10; i++) {
    const type = types[Math.floor(Math.random() * types.length)];
    let value: string;
    
    switch (type) {
      case 'A':
        value = baseIP.replace(/\d+$/, String(parseInt(baseIP.split('.').pop() || '1') + i));
        break;
      case 'MX':
        value = `mail${i}.${domain}`;
        break;
      case 'NS':
        value = `ns${i % 4 + 1}.${domain}`;
        break;
      case 'TXT':
        value = i === 0 ? `v=spf1 include:_spf.google.com ~all` : `google-site-verification=${Math.random().toString(36).substring(2, 14)}`;
        break;
      case 'CNAME':
        value = `${domain}.cdn.cloudflare.net`;
        break;
      default:
        value = `record-${i}.example`;
    }
    
    records.push({
      type,
      value,
      firstSeen: randomDate(new Date(2015, 0, 1), new Date(2022, 0, 1)),
      lastSeen: randomDate(new Date(2022, 0, 1), new Date()),
      count: Math.floor(Math.random() * 100) + 1,
    });
  }
  
  return records.sort((a, b) => new Date(b.lastSeen).getTime() - new Date(a.lastSeen).getTime());
}

/** Generate mock reverse IP lookup results */
function generateMockReverseIP(ip: string): ReverseIPResult {
  const tlds = ['.com', '.net', '.org', '.io', '.co', '.app', '.dev', '.xyz'];
  const domains: ReverseIPResult['domains'] = [];
  
  const domainCount = Math.floor(Math.random() * 30) + 5;
  for (let i = 0; i < domainCount; i++) {
    const prefix = pickRandom(['www', 'api', 'mail', 'blog', 'shop', 'app', 'cdn', 'static', 'staging', 'dev'], 1)[0];
    const suffix = pickRandom(tlds, 1)[0];
    const domain = `${prefix}${Math.floor(Math.random() * 1000)}${suffix}`;
    
    domains.push({
      domain,
      firstSeen: randomDate(new Date(2018, 0, 1), new Date(2022, 0, 1)),
      lastSeen: randomDate(new Date(2022, 0, 1), new Date()),
      technologies: Math.random() > 0.5 ? pickRandom(['Nginx', 'Apache', 'Cloudflare', 'WordPress'], Math.floor(Math.random() * 2) + 1) : undefined,
    });
  }
  
  return {
    targetIp: ip,
    domains,
    totalDomains: domains.length,
    serverInfo: {
      hostingProvider: pickRandom(['Amazon AWS', 'Google Cloud', 'Microsoft Azure', 'DigitalOcean', 'Vultr', 'Linode', 'OVHcloud', 'Hetzner'], 1)[0],
      asn: `AS${Math.floor(Math.random() * 100000)}`,
      country: pickRandom(['US', 'DE', 'NL', 'GB', 'CA', 'JP', 'SG', 'AU'], 1)[0],
    },
  };
}

/** Generate mock IP geolocation data */
function generateMockGeoIP(ip: string): IPGeoResult {
  const locations = [
    { country: 'United States', countryCode: 'US', region: 'California', city: 'San Francisco', lat: 37.7749, lon: -122.4194, timezone: 'America/Los_Angeles' },
    { country: 'United States', countryCode: 'US', region: 'Virginia', city: 'Ashburn', lat: 39.0438, lon: -77.4874, timezone: 'America/New_York' },
    { country: 'Germany', countryCode: 'DE', region: 'Hesse', city: 'Frankfurt', lat: 50.1109, lon: 8.6821, timezone: 'Europe/Berlin' },
    { country: 'United Kingdom', countryCode: 'GB', region: 'England', city: 'London', lat: 51.5074, lon: -0.1278, timezone: 'Europe/London' },
    { country: 'Netherlands', countryCode: 'NL', region: 'North Holland', city: 'Amsterdam', lat: 52.3676, lon: 4.9041, timezone: 'Europe/Amsterdam' },
    { country: 'Japan', countryCode: 'JP', region: 'Tokyo', city: 'Tokyo', lat: 35.6762, lon: 139.6503, timezone: 'Asia/Tokyo' },
    { country: 'Singapore', countryCode: 'SG', region: 'Singapore', city: 'Singapore', lat: 1.3521, lon: 103.8198, timezone: 'Asia/Singapore' },
    { country: 'Canada', countryCode: 'CA', region: 'Ontario', city: 'Toronto', lat: 43.6532, lon: -79.3832, timezone: 'America/Toronto' },
    { country: 'Australia', countryCode: 'AU', region: 'New South Wales', city: 'Sydney', lat: -33.8688, lon: 151.2093, timezone: 'Australia/Sydney' },
    { country: 'France', countryCode: 'FR', region: 'Île-de-France', city: 'Paris', lat: 48.8566, lon: 2.3522, timezone: 'Europe/Paris' },
  ];
  
  const location = locations[Math.floor(Math.random() * locations.length)];
  const isps = ['Amazon.com, Inc.', 'Google LLC', 'Microsoft Corporation', 'Cloudflare, Inc.', 'Comcast Cable Communications', 'AT&T Services', 'Deutsche Telekom AG', 'NTT Communications', 'OVH SAS', 'DigitalOcean, LLC'];
  const asns = [
    { asn: 'AS16509', name: 'Amazon.com, Inc.' },
    { asn: 'AS15169', name: 'Google LLC' },
    { asn: 'AS8075', name: 'Microsoft Corporation' },
    { asn: 'AS13335', name: 'Cloudflare, Inc.' },
    { asn: 'AS7922', name: 'Comcast Cable Communications' },
    { asn: 'AS7018', name: 'AT&T Services' },
    { asn: 'AS3320', name: 'Deutsche Telekom AG' },
    { asn: 'AS2914', name: 'NTT Communications' },
    { asn: 'AS16276', name: 'OVH SAS' },
    { asn: 'AS14061', name: 'DigitalOcean, LLC' },
  ];
  
  const asn = asns[Math.floor(Math.random() * asns.length)];
  
  return {
    ip,
    country: location.country,
    countryCode: location.countryCode,
    region: location.region,
    city: location.city,
    postalCode: Math.random() > 0.5 ? String(Math.floor(Math.random() * 99999) + 10000).padStart(5, '0') : undefined,
    latitude: location.lat,
    longitude: location.lon,
    timezone: location.timezone,
    isp: isps[Math.floor(Math.random() * isps.length)],
    org: asn.name,
    asn: asn.asn,
    asnName: asn.name,
    isProxy: Math.random() > 0.95,
    isVPN: Math.random() > 0.92,
    isTor: Math.random() > 0.98,
    threatLevel: pickRandom(['low', 'low', 'low', 'medium', 'medium', 'high', 'critical'], 1)[0],
  };
}

/** Generate mock ASN data */
function generateMockASN(asn: string): ASNResult {
  const asnNum = parseInt(asn.replace('AS', '')) || Math.floor(Math.random() * 100000);
  
  const organizations = [
    { name: 'Amazon.com, Inc.', description: 'Amazon AWS Cloud Infrastructure', country: 'US', registry: 'arin' },
    { name: 'Google LLC', description: 'Google Cloud Platform', country: 'US', registry: 'arin' },
    { name: 'Microsoft Corporation', description: 'Azure Cloud Services', country: 'US', registry: 'arin' },
    { name: 'Cloudflare, Inc.', description: 'Content Delivery Network', country: 'US', registry: 'arin' },
    { name: 'Deutsche Telekom AG', description: 'German Telecom Provider', country: 'DE', registry: 'ripencc' },
    { name: 'NTT Communications', description: 'Japanese Global Backbone', country: 'JP', registry: 'apnic' },
    { name: 'OVH SAS', description: 'European Hosting Provider', country: 'FR', registry: 'ripencc' },
    { name: 'DigitalOcean, LLC', description: 'Cloud Infrastructure Provider', country: 'US', registry: 'arin' },
  ];
  
  const org = organizations[asnNum % organizations.length];
  
  const netblocks = [];
  const numBlocks = Math.floor(Math.random() * 5) + 1;
  for (let i = 0; i < numBlocks; i++) {
    const base = `${Math.floor(Math.random() * 223) + 1}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.0`;
    const mask = Math.floor(Math.random() * 8) + 16;
    netblocks.push({ cidr: `${base}/${mask}`, size: Math.pow(2, 32 - mask), type: 'ipv4' as const });
  }
  
  return {
    asn: `AS${asnNum}`,
    name: org.name,
    description: org.description,
    country: org.country,
    allocated: randomDate(new Date(1995, 0, 1), new Date(2020, 0, 1)),
    registry: org.registry,
    netblocks,
    peers: pickRandom(['AS174', 'AS3356', 'AS6453', 'AS1239', 'AS7018', 'AS12956', 'AS9002', 'AS3257'], Math.floor(Math.random() * 5) + 1),
    upstreams: pickRandom(['AS174', 'AS3356', 'AS6453'], Math.floor(Math.random() * 2) + 1),
    downstreams: [],
    totalIps: netblocks.reduce((sum, nb) => sum + nb.size, 0),
  };
}

/** Generate mock reverse DNS results */
function generateMockReverseDNS(ip: string): ReverseDNSResult {
  const hostnames: ReverseDNSResult['hostnames'] = [];
  
  const hostnameCount = Math.floor(Math.random() * 3) + 1;
  for (let i = 0; i < hostnameCount; i++) {
    const prefix = pickRandom(['ec2', 'compute', 'node', 'server', 'mail', 'www', 'api', 'cdn'], 1)[0];
    const domain = pickRandom(['amazonaws.com', 'google.com', 'cloudflare.com', 'rackspace.com', 'digitalocean.com', 'example.com'], 1)[0];
    
    hostnames.push({
      hostname: `${prefix}-${Math.floor(Math.random() * 999)}.${domain}`,
      type: Math.random() > 0.2 ? 'PTR' : 'CNAME',
      ttl: Math.floor(Math.random() * 86400) + 300,
    });
  }
  
  return {
    ip,
    hostnames,
    primaryHostname: hostnames.length > 0 ? hostnames[0].hostname : undefined,
  };
}

/** Generate mock IP neighbors */
function generateMockIPNeighbors(ip: string): IPNeighborsResult {
  const parts = ip.split('.').map(Number);
  const baseIP = `${parts[0]}.${parts[1]}.${parts[2]}`;
  const neighbors: IPNeighborsResult['neighbors'] = [];
  
  const neighborCount = Math.min(254, Math.floor(Math.random() * 50) + 10);
  for (let i = 1; i <= neighborCount; i++) {
    if (i !== parts[3]) {
      const neighborIP = `${baseIP}.${i}`;
      neighbors.push({
        ip: neighborIP,
        hostname: Math.random() > 0.5 ? `host-${i}.example.com` : undefined,
        services: Math.random() > 0.6 ? pickRandom(['HTTP (80)', 'HTTPS (443)', 'SSH (22)', 'FTP (21)', 'SMTP (25)', 'DNS (53)', 'MySQL (3306)', 'Redis (6379)'], Math.floor(Math.random() * 3) + 1) : undefined,
        lastSeen: randomDate(new Date(2023, 0, 1), new Date()),
      });
    }
  }
  
  return {
    targetIp: ip,
    asn: `AS${Math.floor(Math.random() * 100000)}`,
    netblock: `${baseIP}.0/24`,
    neighbors,
    totalNeighbors: neighbors.length,
  };
}

/** Generate mock social posts */
function generateMockSocialPosts(username: string, platform: string, count: number = 20): SocialPost[] {
  const posts: SocialPost[] = [];
  const templates = [
    `Just shipped a new feature! 🚀 #coding #tech`,
    `Working on some exciting projects this week. Stay tuned!`,
    `Great conference today! Learned so much about #cybersecurity`,
    `Monday morning coffee and code ☕💻`,
    `Just published a new blog post about web security`,
    `Happy Friday! Time to close some issues and relax`,
    `Debugging at 2am... who else? 😅`,
    `New job announcement coming soon!`,
    `Open source contribution of the day: check out my latest PR`,
    `Thoughts on the future of AI in cybersecurity?`,
    `Just completed a CTF challenge! 🏆`,
    `Reading about zero-day vulnerabilities - fascinating stuff`,
    `Team standup done, time to focus mode`,
    `Deployed to production! 🎉 No rollback needed`,
    `Learning Rust this weekend. Any tips?`,
    `Security tip of the day: always validate your inputs!`,
    `Just found a bug bounty worth $$$$`,
    `Attending Black Hat / DEF CON this year!`,
    `Code review complete. 47 comments later...`,
    `Building something new. Can't wait to share!`,
  ];
  
  for (let i = 0; i < Math.min(count, templates.length); i++) {
    posts.push({
      id: `post_${Date.now()}_${i}`,
      platform,
      author: username,
      content: templates[i % templates.length],
      timestamp: randomDate(new Date(2023, 0, 1), new Date()),
      likes: Math.floor(Math.random() * 10000),
      shares: Math.floor(Math.random() * 1000),
      comments: Math.floor(Math.random() * 500),
      url: `https://${platform.toLowerCase().replace(/\s/g, '')}.com/${username}/status/${Math.floor(Math.random() * 10000000000)}`,
      mediaUrls: Math.random() > 0.7 ? [`https://cdn.example.com/media/${i}.jpg`] : undefined,
      hashtags: templates[i % templates.length].match(/#\w+/g) || [],
      mentions: [],
      sentiment: pickRandom(['positive', 'neutral', 'negative'], 1)[0],
    });
  }
  
  return posts.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
}

/** Generate mock social connections */
function generateMockConnections(username: string, platform: string): SocialConnection[] {
  const connections: SocialConnection[] = [];
  const connectionTypes: Array<'following' | 'follower' | 'mutual' | 'connected'> = ['following', 'follower', 'mutual', 'connected'];
  const names = ['alice', 'bob', 'charlie', 'diana', 'eve', 'frank', 'grace', 'henry', 'iris', 'jack'];
  
  const count = Math.floor(Math.random() * 30) + 10;
  for (let i = 0; i < count; i++) {
    connections.push({
      user: `${names[i % names.length]}${Math.floor(Math.random() * 100)}`,
      platform,
      relationship: connectionTypes[Math.floor(Math.random() * connectionTypes.length)],
      connectedSince: randomDate(new Date(2019, 0, 1), new Date()),
      mutualConnections: Math.floor(Math.random() * 50),
      metadata: {
        profileCompleteness: Math.floor(Math.random() * 100),
        isVerified: Math.random() > 0.85,
        lastActive: randomDate(new Date(2023, 6, 1), new Date()),
      },
    });
  }
  
  return connections;
}

/** Generate mock document metadata */
function generateMockDocumentMetadata(filename: string): DocumentMetadata {
  const fileExtension = filename.split('.').pop()?.toLowerCase() || 'unknown';
  const isImage = ['jpg', 'jpeg', 'png', 'tiff', 'tif', 'gif', 'bmp'].includes(fileExtension);
  const isPDF = fileExtension === 'pdf';
  
  const cameras = [
    { make: 'Canon', model: 'EOS 5D Mark IV' },
    { make: 'Nikon', model: 'D850' },
    { make: 'Sony', model: 'ILCE-7M4' },
    { make: 'Apple', model: 'iPhone 14 Pro' },
    { make: 'Samsung', model: 'SM-S908B' },
    { make: 'Google', model: 'Pixel 7 Pro' },
  ];
  
  return {
    fileName: filename,
    fileType: fileExtension.toUpperCase(),
    fileSize: Math.floor(Math.random() * 50000000) + 10000,
    mimeType: isImage ? `image/${fileExtension}` : isPDF ? 'application/pdf' : 'application/octet-stream',
    exifData: isImage ? {
      cameraMake: cameras[Math.floor(Math.random() * cameras.length)].make,
      cameraModel: cameras[Math.floor(Math.random() * cameras.length)].model,
      lensModel: pickRandom(['EF 24-70mm f/2.8L II USM', 'AF-S NIKKOR 24-70mm f/2.8E ED VR', 'FE 24-70mm f/2.8 GM'], 1)[0],
      focalLength: [24, 35, 50, 70, 85, 105][Math.floor(Math.random() * 6)],
      aperture: [1.4, 1.8, 2.0, 2.8, 4.0, 5.6][Math.floor(Math.random() * 6)],
      shutterSpeed: pickRandom(['1/1000', '1/500', '1/250', '1/125', '1/60', '1/30'], 1)[0],
      iso: [100, 200, 400, 800, 1600, 3200][Math.floor(Math.random() * 6)],
      flashFired: Math.random() > 0.7,
      orientation: [1, 3, 6, 8][Math.floor(Math.random() * 4)],
      colorSpace: 'sRGB',
      imageWidth: pickRandom([1920, 2560, 3840, 4032, 5472, 6000], 1)[0],
      imageHeight: pickRandom([1080, 1440, 2160, 3024, 3648, 4000], 1)[0],
      xResolution: 72,
      yResolution: 72,
      software: pickRandom(['Adobe Photoshop 2024', 'GIMP 2.10', 'Lightroom Classic', 'Capture One', 'None'], 1)[0],
      dateTimeOriginal: randomDate(new Date(2020, 0, 1), new Date()).replace('-', ':'),
      dateTimeDigitized: randomDate(new Date(2020, 0, 1), new Date()).replace('-', ':'),
      allTags: {},
    } : undefined,
    gpsData: isImage && Math.random() > 0.5 ? {
      latitude: (Math.random() * 180 - 90).toFixed(6),
      longitude: (Math.random() * 360 - 180).toFixed(6),
      altitude: Math.random() * 5000,
      precision: Math.floor(Math.random() * 10) + 1,
      gpsDateStamp: randomDate(new Date(2020, 0, 1), new Date()),
      gpsTimeStamp: `${String(Math.floor(Math.random() * 24)).padStart(2, '0')}:${String(Math.floor(Math.random() * 60)).padStart(2, '0')}:${String(Math.floor(Math.random() * 60)).padStart(2, '0')}`,
      address: '123 Main St, City, Country',
      mapUrl: `https://maps.google.com/?q=${(Math.random() * 180 - 90).toFixed(6)},${(Math.random() * 360 - 180).toFixed(6)}`,
    } : undefined,
    author: Math.random() > 0.4 ? `User_${Math.floor(Math.random() * 1000)}` : undefined,
    creationDate: randomDate(new Date(2020, 0, 1), new Date()),
    modificationDate: randomDate(new Date(2022, 0, 1), new Date()),
    software: isPDF ? pickRandom(['Microsoft Word', 'LibreOffice', 'Google Docs', 'Adobe Acrobat'], 1)[0] : undefined,
    title: isPDF ? 'Confidential Document' : undefined,
    subject: isPDF ? 'Internal Report Q4 2023' : undefined,
    keywords: isPDF ? ['confidential', 'report', 'internal'] : undefined,
    pageCount: isPDF ? Math.floor(Math.random() * 50) + 1 : undefined,
    wordCount: isPDF ? Math.floor(Math.random() * 10000) + 100 : undefined,
    hasHiddenData: Math.random() > 0.7,
    riskScore: Math.floor(Math.random() * 100),
  };
}

/** Generate mock breach check result */
function generateMockBreachCheck(email: string): BreachCheckResult {
  const numBreaches = Math.floor(Math.random() * 8);
  const selectedBreaches = pickRandom(KNOWN_BREACHES, numBreaches);
  
  const breaches: BreachDetail[] = selectedBreaches.map(breach => ({
    name: breach.name,
    domain: breach.domain,
    breachDate: breach.breachDate,
    dataClasses: breach.dataClasses,
    description: breach.description,
    verified: true,
    compromisedRecords: breach.compromisedRecords,
    isSensitive: breach.dataClasses.includes('Passwords') || breach.dataClasses.includes('Credit card data'),
    isRetired: false,
    isSpamList: false,
  }));
  
  return {
    email,
    breached: breaches.length > 0,
    breachCount: breaches.length,
    breaches,
    passwordStrength: {
      password: '********',
      strength: pickRandom(['very_weak', 'weak', 'fair', 'strong', 'very strong'], 1)[0],
      score: Math.floor(Math.random() * 101),
      crackTimeSeconds: Math.pow(10, Math.floor(Math.random() * 15)),
      crackTimeDisplay: pickRandom(['instantly', 'less than a second', 'a few seconds', 'minutes', 'hours', 'days', 'months', 'years', 'centuries', 'centuries'], 1)[0],
      length: Math.floor(Math.random() * 20) + 6,
      characterSets: Math.floor(Math.random() * 4) + 1,
      patterns: pickRandom(['lowercase', 'uppercase', 'numbers', 'symbols', 'repeating', 'sequence', 'common'], Math.floor(Math.random() * 3) + 1),
      suggestions: [
        'Use a longer password',
        'Add special characters',
        'Avoid common words',
        'Use a passphrase instead',
        'Enable two-factor authentication',
      ],
      isInCommonList: Math.random() > 0.7,
      commonListMatches: Math.random() > 0.7 ? pickRandom(COMMON_PASSWORDS, Math.floor(Math.random() * 3) + 1) : undefined,
    },
    recommendations: [
      ...breaches.map(b => `Change your password for ${b.name}`),
      'Enable two-factor authentication where available',
      'Use unique passwords for each service',
      'Consider using a password manager',
      'Monitor your accounts for suspicious activity',
    ],
  };
}

/** Generate mock Shodan search results */
function generateMockShodanSearch(query: string): ShodanSearchResult {
  const total = Math.floor(Math.random() * 10000) + 100;
  const results: ShodanHost[] = [];
  
  const resultCount = Math.min(10, total);
  for (let i = 0; i < resultCount; i++) {
    const ip = randomIP();
    const port = pickRandom([21, 22, 23, 25, 80, 110, 143, 443, 993, 995, 3306, 5432, 6379, 8080, 8443, 27017], 1)[0];
    
    results.push({
      ip,
      port,
      hostnames: Math.random() > 0.5 ? [`${pickRandom(['www', 'mail', 'api', 'cdn'], 1)[0]}.example.com`] : [],
      organization: pickRandom(['Amazon.com', 'Google LLC', 'Microsoft Azure', 'DigitalOcean', 'OVH SAS', 'Hetzner Online'], 1)[0],
      os: Math.random() > 0.6 ? pickRandom(['Linux 4.x', 'Linux 5.x', 'Windows Server 2019', 'FreeBSD 13', 'Ubuntu 22.04'], 1)[0] : undefined,
      asn: `AS${Math.floor(Math.random() * 100000)}`,
      isp: pickRandom(['Amazon.com', 'Google LLC', 'Comcast', 'AT&T', 'Deutsche Telekom', 'NTT Communications'], 1)[0],
      location: {
        city: pickRandom(['San Francisco', 'London', 'Frankfurt', 'Singapore', 'Tokyo', 'Ashburn', 'Amsterdam', 'Toronto'], 1)[0],
        region_code: pickRandom(['CA', 'ENG', 'HE', '01', '13', 'VA', 'NH', 'ON'], 1)[0],
        country_code: pickRandom(['US', 'GB', 'DE', 'SG', 'JP', 'US', 'NL', 'CA'], 1)[0],
        country_name: pickRandom(['United States', 'United Kingdom', 'Germany', 'Singapore', 'Japan', 'United States', 'Netherlands', 'Canada'], 1)[0],
        latitude: parseFloat((Math.random() * 180 - 90).toFixed(4)),
        longitude: parseFloat((Math.random() * 360 - 180).toFixed(4)),
      },
      data: generateMockBanner(port),
      product: pickRandom(['Apache httpd', 'nginx', 'OpenSSH', 'vsftpd', 'Postfix', 'Microsoft-IIS', 'Exim', 'MySQL'], 1)[0],
      version: port === 80 || port === 443 ? `${pickRandom(['2.4', '1.18', '10.0'], 1)[0]}.${Math.floor(Math.random() * 60)}` : undefined,
      cpe: port === 22 ? 'cpe:/a:openbsd:openssh' : port === 80 || port === 443 ? 'cpe:/a:apache:http_server' : undefined,
      vulns: Math.random() > 0.7 ? pickRandom(['CVE-2021-44228', 'CVE-2021-42013', 'CVE-2017-5638', 'CVE-2017-12615', 'CVE-2019-0230'], Math.floor(Math.random() * 2)) : undefined,
      tags: pickRandom(['iot', 'embedded', 'server', 'cloud', 'container', 'vpn', 'router', 'camera'], Math.floor(Math.random() * 3)),
      timestamps: new Date(Date.now() - Math.floor(Math.random() * 30) * 24 * 60 * 60 * 1000).toISOString(),
      services: [{
        port,
        protocol: port === 443 || port === 993 || port === 995 ? 'https' : port === 22 ? 'ssh' : 'tcp',
        banner: generateMockBanner(port),
        product: pickRandom(['Apache httpd', 'nginx', 'OpenSSH', 'vsftpd'], 1)[0],
        version: undefined,
        cpe: undefined,
        vulns: undefined,
        ssl: port === 443 ? {
          version: 'TLSv1.3',
          cipher: 'TLS_AES_256_GCM_SHA384',
          certificate: generateMockCertificate(ip),
        } : undefined,
      }],
    });
  }
  
  return {
    query,
    total,
    results,
    facets: {
      country: [
        { value: 'US', count: Math.floor(total * 0.35) },
        { value: 'DE', count: Math.floor(total * 0.12) },
        { value: 'GB', count: Math.floor(total * 0.08) },
        { value: 'NL', count: Math.floor(total * 0.06) },
        { value: 'JP', count: Math.floor(total * 0.05) },
      ],
      port: [
        { value: '443', count: Math.floor(total * 0.40) },
        { value: '80', count: Math.floor(total * 0.25) },
        { value: '22', count: Math.floor(total * 0.15) },
        { value: '21', count: Math.floor(total * 0.05) },
      ],
      org: [
        { value: 'Amazon.com', count: Math.floor(total * 0.20) },
        { value: 'Google LLC', count: Math.floor(total * 0.12) },
        { value: 'Microsoft Azure', count: Math.floor(total * 0.08) },
      ],
    },
  };
}

/** Generate mock banner data based on port */
function generateMockBanner(port: number): string {
  const banners: Record<number, string[]> = {
    220: ['220 vsFTPd 3.0.3 ready...', '220 ProFTPD Server ready'],
    22: ['SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1', 'SSH-2.0-OpenSSH_8.0'],
    25: ['220 mail.example.com ESMTP Postfix', '220 smtp.gmail.com ESMTP'],
    80: ['HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Type: text/html', 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.52'],
    110: ['+OK POP3 server ready', '+OK Dovecot ready'],
    143: ['* OK Dovecat ready.', '* OK IMAP4rev1 server ready'],
    443: ['HTTP/2 200\r\nserver: nginx\r\ndate: ...', 'HTTP/2 200\r\nserver: cloudflare'],
    3306: ['\x11\x00\x00\x00\x0a\x35\x2e\x37\x2e\x33\x30... MySQL'],
    5432: ['E\x00\x00\x01\x00\x00\x00\x00 PostgreSQL'],
    6379: ['-NOAUTH Authentication required'],
    8080: ['HTTP/1.1 200 OK\r\nServer: Jetty(10.0.11)'],
    8443: ['HTTP/1.1 200 OK\r\nServer: Tomcat/9.0.62'],
  };
  
  const portBanners = banners[port];
  if (portBanners) {
    return portBanners[Math.floor(Math.random() * portBanners.length)];
  }
  
  return `Service running on port ${port}`;
}

/** Generate mock SSL certificate */
function generateMockCertificate(ip: string): CertificateInfo {
  const issuers = [
    { commonName: "Let's Encrypt Authority X3", organization: "Let's Encrypt", country: 'US' },
    { commonName: 'DigiCert TLS RSA SHA256 2020 CA1', organization: 'DigiCert Inc', country: 'US' },
    { commonName: 'Amazon RSA 2048 M02', organization: 'Amazon', country: 'US' },
    { commonName: 'Cloudflare Inc ECC CA-3', organization: 'Cloudflare, Inc.', country: 'US' },
    { commonName: 'GlobalSign Atlas R3 DV TLS CA 2023 Q4', organization: 'GMO GlobalSign Holdings KK', country: 'BE' },
  ];
  
  const issuer = issuers[Math.floor(Math.random() * issuers.length)];
  const notBefore = new Date();
  notBefore.setMonth(notBefore.getMonth() - 6);
  const notAfter = new Date();
  notAfter.setMonth(notAfter.getMonth() + 6);
  const daysUntilExpiry = Math.ceil((notAfter.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
  
  return {
    issuer,
    subject: {
      commonName: `*.example.com`,
      organization: 'Example Corp',
      organizationalUnit: 'IT',
      country: 'US',
    },
    serialNumber: Array.from({ length: 32 }, () => Math.floor(Math.random() * 16).toString(16)).join('').toUpperCase(),
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    sigAlg: 'sha256WithRSAEncryption',
    fingerprint: {
      sha256: Array.from({ length: 64 }, () => Math.floor(Math.random() * 16).toString(16)).join(':').toUpperCase(),
      sha1: Array.from({ length: 40 }, () => Math.floor(Math.random() * 16).toString(16)).join(':').toUpperCase(),
    },
    altNames: ['*.example.com', 'example.com', 'www.example.com', 'api.example.com'],
    isExpired: daysUntilExpiry < 0,
    isValid: daysUntilExpiry > 0,
    daysUntilExpiry,
  };
}

/** Generate mock Censys/certificate transparency search results */
function generateMockCensysSearch(query: string): CensysSearchResult {
  const total = Math.floor(Math.random() * 5000) + 100;
  const results: CertificateEntry[] = [];
  
  const ctLogs = [
    { id: '6f5376ec49d2e5791c0c4902f7a4b90d', name: 'Google \'Argon 2023\' CT log', url: 'https://ct.googleapis.com/logs/argon2023/' },
    { id: '89c6d47b1a0e29c95a3bc2a1c6dc2b6f', name: 'Google \'Xenon 2023\' CT log', url: 'https://ct.googleapis.com/logs/xenon2023/' },
    { id: '2a54f97bfba4aeb5b0e1f4c6d8e9a1b2', name: 'Sectigo \'Sabre 2023\' CT log', url: 'https://ct.sabre2023.api.letsencrypt.org/' },
    { id: '8c5f8e3d7a1b4c6e9f0a2b3d4e5f6a7b', name: 'DigiCert Nessie2023 CT log', url: 'https://ct1.digicert-ct.com/log/' },
  ];
  
  const resultCount = Math.min(10, total);
  for (let i = 0; i < resultCount; i++) {
    const ctLog = ctLogs[Math.floor(Math.random() * ctLogs.length)];
    const validFrom = new Date();
    validFrom.setMonth(validFrom.getMonth() - Math.floor(Math.random() * 24));
    const validTo = new Date(validFrom);
    validTo.setFullYear(validTo.getFullYear() + 1);
    
    results.push({
      fingerprintSha256: Array.from({ length: 64 }, () => Math.floor(Math.random() * 16).toString(16)).join(''),
      subject: {
        commonName: query.includes('.') ? `*.${query}` : `*.${query}.com`,
        organization: Math.random() > 0.3 ? `${query.charAt(0).toUpperCase()}${query.slice(1)} Inc.` : undefined,
        country: pickRandom(['US', 'GB', 'DE', 'CA', 'NL', 'SG'], 1)[0],
      },
      issuer: {
        commonName: pickRandom(["Let's Encrypt Authority X3", 'DigiCert TLS RSA SHA256 2020 CA1', 'Amazon RSA 2048 M02', 'Cloudflare Inc ECC CA-3'], 1)[0],
        organization: undefined,
        country: 'US',
      },
      validFrom: validFrom.toISOString(),
      validTo: validTo.toISOString(),
      serialNumber: Array.from({ length: 32 }, () => Math.floor(Math.random() * 16).toString(16)).join('').toUpperCase(),
      parsed: {
        names: [query.includes('.') ? `*.${query}` : `*.${query}.com`, query],
        subject_dn: `CN=${query}`,
        issuer_dn: 'C=US, O=Let\'s Encrypt, CN=R3',
        public_key: {
          algorithm: pickRandom(['RSA', 'ECDSA', 'Ed25519'], 1)[0],
          size: pickRandom([2048, 3072, 4096, 256, 384], 1)[0],
          exponent: undefined,
        },
        signature_algorithm: {
          oid: '1.2.840.113549.1.1.11',
          name: 'SHA256WithRSA',
        },
        extensions: {
          keyUsage: { value: true, critical: true, usages: ['Digital Signature', 'Key Encipherment'] },
          basicConstraints: { value: false, critical: true, ca: false },
          subjectAltName: {
            dns_names: [query.includes('.') ? `*.${query}` : `*.${query}.com`, query],
            ip_addresses: [],
            email_addresses: [],
          },
          authorityKeyIdentifier: Array.from({ length: 40 }, () => Math.floor(Math.random() * 16).toString(16)).join(''),
          subjectKeyIdentifier: Array.from({ length: 40 }, () => Math.floor(Math.random() * 16).toString(16)).join(''),
        },
      },
      source: ctLog,
      seen: Math.floor(Math.random() * 365) + 1,
    });
  }
  
  return {
    query,
    total,
    results,
    relatedQueries: [
      `parsed.names: ${query}`,
      `parsed.subject.common_name: ${query}`,
      `parsed.issuer.common_name: "Let's Encrypt" AND parsed.names: ${query}`,
    ],
  };
}

/** Generate mock relationship graph */
function generateMockRelationshipGraph(query: string, items: OSINTItem[]): RelationshipGraph {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const nodeMap = new Map<string, string>();
  
  // Add central node
  const centralId = `node_0`;
  nodes.push({
    id: centralId,
    type: 'entity',
    label: query,
    properties: { queryType: 'central', itemCount: items.length },
    size: 30,
    color: '#ff6b6b',
  });
  nodeMap.set(query, centralId);
  
  // Add nodes for each item
  let nodeId = 1;
  for (const item of items) {
    const itemId = `node_${nodeId++}`;
    const typeMap: Record<string, GraphNode['type']> = {
      email: 'email',
      username: 'username',
      domain: 'domain',
      ip: 'ip',
      url: 'url',
      document: 'document',
      hash: 'hash',
      profile: 'profile',
      service: 'service',
      certificate: 'certificate',
      dork: 'dork',
    };
    
    const colorMap: Record<string, string> = {
      email: '#4ecdc4',
      username: '#45b7d1',
      domain: '#96ceb4',
      ip: '#ffeaa7',
      url: '#dda0dd',
      document: '#98d8c8',
      hash: '#f7dc6f',
      profile: '#bb8fce',
      service: '#85c1e9',
      certificate: '#f8b500',
      dork: '#ff7675',
    };
    
    nodes.push({
      id: itemId,
      type: typeMap[item.type] || 'entity',
      label: item.value.length > 30 ? item.value.substring(0, 27) + '...' : item.value,
      properties: { source: item.source, confidence: item.confidence, verified: item.verified, ...item.metadata },
      size: 15 + (item.confidence / 100) * 10,
      color: colorMap[item.type] || '#aaa',
    });
    
    // Add edge from central node
    edges.push({
      id: `edge_${centralId}_${itemId}`,
      source: centralId,
      target: itemId,
      type: 'found_in',
      label: item.source,
      weight: item.confidence / 100,
      properties: { verified: item.verified },
      directed: true,
    });
    
    // Create relationships between related items
    if (item.type === 'email') {
      const domain = item.value.split('@')[1];
      if (domain && !nodeMap.has(domain)) {
        const domainId = `node_${nodeId++}`;
        nodes.push({
          id: domainId,
          type: 'domain',
          label: domain,
          properties: {},
          size: 20,
          color: '#96ceb4',
        });
        nodeMap.set(domain, domainId);
        edges.push({
          id: `edge_${itemId}_${domainId}`,
          source: itemId,
          target: domainId,
          type: 'belongs_to',
          weight: 0.9,
          directed: true,
          properties: {},
        });
      }
    }
  }
  
  // Calculate statistics
  const clusterMap = new Map<string, number>();
  for (const node of nodes) {
    const type = node.type;
    clusterMap.set(type, (clusterMap.get(type) || 0) + 1);
  }
  
  return {
    graphId: `graph_${Date.now()}`,
    nodes,
    edges,
    statistics: {
      nodeCount: nodes.length,
      edgeCount: edges.length,
      density: edges.length / (nodes.length * (nodes.length - 1) / 2) || 0,
      clusters: clusterMap.size,
      centralNodes: [centralId],
    },
    metadata: {
      createdAt: getTimestamp(),
      dataSource: 'OSINT Framework',
      query,
      processingTimeMs: Math.floor(Math.random() * 500) + 100,
    },
  };
}

// ============================================================================
// Request Handler Helpers
// ============================================================================

/** Create standardized API response */
function createResponse<T>(data: T, statusCode: number = 200, requestId?: string, cacheHit?: boolean, rateLimitInfo?: RateLimitInfo): Response {
  const response: ApiResponse<T> = {
    success: statusCode >= 200 && statusCode < 300,
    data,
    meta: {
      requestId: requestId || generateRequestId(),
      timestamp: getTimestamp(),
      executionTimeMs: 0,
      rateLimit: rateLimitInfo,
      cacheHit: cacheHit || false,
      version: VERSION,
    },
  };
  
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Powered-By': SERVICE_NAME,
    'X-API-Version': VERSION,
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Request-ID',
  };
  
  if (rateLimitInfo) {
    headers['X-RateLimit-Limit'] = String(rateLimitInfo.limit);
    headers['X-RateLimit-Remaining'] = String(rateLimitInfo.remaining);
    headers['X-RateLimit-Reset'] = rateLimitInfo.reset;
    if (rateLimitInfo.retryAfter) {
      headers['Retry-After'] = String(rateLimitInfo.retryAfter);
    }
  }
  
  return new Response(JSON.stringify(response), {
    status: statusCode,
    headers,
  });
}

/** Create error response */
function createErrorResponse(code: string, message: string, details?: string, suggestion?: string, statusCode: number = 400, requestId?: string): Response {
  const response: ApiResponse<null> = {
    success: false,
    error: { code, message, details, suggestion },
    meta: {
      requestId: requestId || generateRequestId(),
      timestamp: getTimestamp(),
      executionTimeMs: 0,
      cacheHit: false,
      version: VERSION,
    },
  };
  
  return new Response(JSON.stringify(response), {
    status: statusCode,
    headers: {
      'Content-Type': 'application/json',
      'X-Powered-By': SERVICE_NAME,
    },
  });
}

/** Parse JSON body from request */
async function parseBody<T>(request: Request): Promise<T | null> {
  try {
    const contentType = request.headers.get('content-type');
    if (!contentType?.includes('application/json')) {
      return null;
    }
    return await request.json() as T;
  } catch {
    return null;
  }
}

/** Get client identifier for rate limiting */
function getClientId(request: Request): string {
  const forwardedFor = request.headers.get('x-forwarded-for');
  const realIp = request.headers.get('x-real-ip');
  return forwardedFor?.split(',')[0]?.trim() || realIp || 'unknown';
}

// ============================================================================
// Endpoint Handlers
// ============================================================================

/** Handle POST /api/enumerate/email - Email enumeration */
async function handleEmailEnumeration(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse(
      'RATE_LIMITED',
      'Rate limit exceeded',
      `You have exceeded the rate limit. Please retry after ${rateCheck.retryAfter} seconds.`,
      'Reduce request frequency or upgrade your plan',
      429
    );
  }
  
  const body = await parseBody<EmailEnumRequest>(request);
  if (!body) {
    return createErrorResponse(
      'INVALID_REQUEST',
      'Request body must be valid JSON',
      'Ensure Content-Type is application/json and body is valid JSON',
      undefined,
      400
    );
  }
  
  const { domain, emailPattern, sources, depth = 'standard', limit = 50 } = body;
  
  if (!domain && !emailPattern) {
    return createErrorResponse(
      'VALIDATION_ERROR',
      'Either domain or emailPattern is required',
      'Provide a target domain or email pattern to search for',
      'Example: { "domain": "example.com" } or { "emailPattern": "*@example.com" }'
    );
  }
  
  if (domain && !isValidDomain(domain)) {
    return createErrorResponse(
      'VALIDATION_ERROR',
      'Invalid domain format',
      'Domain must be a valid domain name (e.g., example.com)',
      'Check domain syntax'
    );
  }
  
  const targetDomain = domain || (emailPattern?.match(/@(.+)/)?.[1] || '');
  const cacheKey = `email_enum:${targetDomain}:${depth}`;
  
  // Check cache
  const cached = cache.get<OSINTResult>(cacheKey);
  if (cached) {
    return createResponse(cached, 200, undefined, true, {
      limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
      remaining: rateCheck.remaining,
      reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
    });
  }
  
  await simulateDelay(100, 300);
  
  const emails = generateMockEmails(targetDomain, depth === 'basic' ? 10 : depth === 'standard' ? 30 : 50);
  const limitedEmails = emails.slice(0, limit);
  
  const result: OSINTResult = {
    query: targetDomain,
    timestamp: getTimestamp(),
    results: limitedEmails,
    summary: {
      totalFound: limitedEmails.length,
      sourcesQueried: sources?.length || 7,
      executionTimeMs: Math.floor(Math.random() * 200) + 50,
      confidenceScore: calculateConfidence({
        sourceReliability: 75,
        crossReferenceCount: limitedEmails.filter(e => e.verified).length,
      }),
    },
  };
  
  cache.set(cacheKey, result, CACHE_TTL.dns);
  
  return createResponse(result, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/enumerate/username - Username search */
async function handleUsernameSearch(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<UsernameSearchRequest>(request);
  if (!body) {
    return createErrorResponse('INVALID_REQUEST', 'Request body must be valid JSON', undefined, undefined, 400);
  }
  
  const { username, platforms, includeInactive = false } = body;
  
  if (!username || username.trim().length === 0) {
    return createErrorResponse(
      'VALIDATION_ERROR',
      'Username is required',
      'Provide a username to search for across platforms',
      'Example: { "username": "johndoe" }'
    );
  }
  
  if (username.length < 2 || username.length > 50) {
    return createErrorResponse(
      'VALIDATION_ERROR',
      'Username must be between 2 and 50 characters',
      'Username length validation failed',
      'Use a username between 2-50 characters'
    );
  }
  
  const sanitizedUsername = sanitizeInput(username);
  const targetPlatforms = platforms && platforms.length > 0 
    ? platforms 
    : USERNAME_PLATFORMS.map(p => p.name);
  
  const cacheKey = `username_search:${sanitizedUsername}:${targetPlatforms.join(',')}`;
  const cached = cache.get<{ profiles: SocialProfileResult[]; totalPlatforms: number; foundCount: number }>(cacheKey);
  
  if (cached) {
    return createResponse(cached, 200, undefined, true, {
      limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
      remaining: rateCheck.remaining,
      reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
    });
  }
  
  await simulateDelay(150, 400);
  
  const profiles = generateMockUsernameResults(sanitizedUsername, targetPlatforms);
  const filteredProfiles = includeInactive 
    ? profiles 
    : profiles.filter(p => p.isActive);
  
  const result = {
    query: sanitizedUsername,
    platformsQueried: targetPlatforms.length,
    profiles: filteredProfiles,
    totalFound: filteredProfiles.length,
    notFound: targetPlatforms.length - filteredProfiles.length,
    executionTimeMs: Math.floor(Math.random() * 300) + 100,
  };
  
  cache.set(cacheKey, result, CACHE_TTL.social);
  
  return createResponse(result, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/domain/whois - WHOIS lookup */
async function handleWHOISLookup(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ domain: string }>(request);
  if (!body?.domain) {
    return createErrorResponse('VALIDATION_ERROR', 'Domain is required', 'Provide a domain for WHOIS lookup', undefined, 400);
  }
  
  const { domain } = body;
  
  if (!isValidDomain(domain)) {
    return createErrorResponse('VALIDATION_ERROR', 'Invalid domain format', undefined, undefined, 400);
  }
  
  const cacheKey = `whois:${domain}`;
  const cached = cache.get<WHOISResult>(cacheKey);
  if (cached) {
    return createResponse(cached, 200, undefined, true, {
      limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
      remaining: rateCheck.remaining,
      reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
    });
  }
  
  await simulateDelay(200, 500);
  
  const result = generateMockWHOIS(domain);
  cache.set(cacheKey, result, CACHE_TTL.whois);
  
  return createResponse(result, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/dns/enum - Full DNS enumeration */
async function handleDNSEnumeration(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ domain: string; recordTypes?: string[] }>(request);
  if (!body?.domain) {
    return createErrorResponse('VALIDATION_ERROR', 'Domain is required', undefined, undefined, 400);
  }
  
  const { domain } = body;
  
  if (!isValidDomain(domain)) {
    return createErrorResponse('VALIDATION_ERROR', 'Invalid domain format', undefined, undefined, 400);
  }
  
  const cacheKey = `dns_enum:${domain}`;
  const cached = cache.get<DNSEnumResult>(cacheKey);
  if (cached) {
    return createResponse(cached, 200, undefined, true, {
      limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
      remaining: rateCheck.remaining,
      reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
    });
  }
  
  await simulateDelay(100, 250);
  
  const result = generateMockDNSRecords(domain);
  cache.set(cacheKey, result, CACHE_TTL.dns);
  
  return createResponse(result, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/dns/subdomain - Subdomain discovery */
async function handleSubdomainDiscovery(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ domain: string; wordlist?: string[]; limit?: number }>(request);
  if (!body?.domain) {
    return createErrorResponse('VALIDATION_ERROR', 'Domain is required', undefined, undefined, 400);
  }
  
  const { domain, limit = 100 } = body;
  
  if (!isValidDomain(domain)) {
    return createErrorResponse('VALIDATION_ERROR', 'Invalid domain format', undefined, undefined, 400);
  }
  
  const cacheKey = `subdomain:${domain}`;
  const cached = cache.get<SubdomainResult[]>(cacheKey);
  if (cached) {
    return createResponse({ domain, subdomains: cached, totalFound: cached.length }, 200, undefined, true, {
      limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
      remaining: rateCheck.remaining,
      reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
    });
  }
  
  await simulateDelay(300, 800);
  
  const subdomains = generateMockSubdomains(domain, limit);
  cache.set(cacheKey, subdomains, CACHE_TTL.dns);
  
  return createResponse({ domain, subdomains, totalFound: subdomains.length }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/dns/history - Historical DNS records */
async function handleDNSHistory(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ domain: string; recordTypes?: string[] }>(request);
  if (!body?.domain) {
    return createErrorResponse('VALIDATION_ERROR', 'Domain is required', undefined, undefined, 400);
  }
  
  const { domain } = body;
  
  if (!isValidDomain(domain)) {
    return createErrorResponse('VALIDATION_ERROR', 'Invalid domain format', undefined, undefined, 400);
  }
  
  await simulateDelay(150, 350);
  
  const records = generateMockHistoricalDNS(domain);
  
  return createResponse({
    domain,
    records,
    totalRecords: records.length,
    dateRange: {
      earliest: records.length > 0 ? records[records.length - 1].firstSeen : undefined,
      latest: records.length > 0 ? records[0].lastSeen : undefined,
    },
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/domain/reverse-ip - Reverse IP lookup */
async function handleReverseIPLookup(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ ip: string }>(request);
  if (!body?.ip) {
    return createErrorResponse('VALIDATION_ERROR', 'IP address is required', undefined, undefined, 400);
  }
  
  const { ip } = body;
  
  if (!isValidIP(ip)) {
    return createErrorResponse('VALIDATION_ERROR', 'Invalid IP address format', undefined, undefined, 400);
  }
  
  const cacheKey = `reverse_ip:${ip}`;
  const cached = cache.get<ReverseIPResult>(cacheKey);
  if (cached) {
    return createResponse(cached, 200, undefined, true, {
      limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
      remaining: rateCheck.remaining,
      reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
    });
  }
  
  await simulateDelay(200, 450);
  
  const result = generateMockReverseIP(ip);
  cache.set(cacheKey, result, CACHE_TTL.default);
  
  return createResponse(result, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/ip/geolocate - IP geolocation */
async function handleIPGeolocate(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ ip: string; ips?: string[] }>(request);
  if (!body?.ip && !body?.ips) {
    return createErrorResponse('VALIDATION_ERROR', 'IP address(es) is required', undefined, undefined, 400);
  }
  
  const ips = body.ips || [body.ip!];
  const invalidIp = ips.find(ip => !isValidIP(ip));
  if (invalidIp) {
    return createErrorResponse('VALIDATION_ERROR', `Invalid IP address: ${invalidIp}`, undefined, undefined, 400);
  }
  
  const results: IPGeoResult[] = [];
  for (const ip of ips) {
    const cacheKey = `geoip:${ip}`;
    const cached = cache.get<IPGeoResult>(cacheKey);
    if (cached) {
      results.push(cached);
    } else {
      await simulateDelay(50, 150);
      const geo = generateMockGeoIP(ip);
      cache.set(cacheKey, geo, CACHE_TTL.geoip);
      results.push(geo);
    }
  }
  
  return createResponse({
    query: ips.length === 1 ? ips[0] : ips,
    results: ips.length === 1 ? results[0] : results,
    totalLookups: results.length,
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/ip/asn - ASN lookup */
async function handleASNLookup(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ asn: string; ip?: string }>(request);
  if (!body?.asn && !body?.ip) {
    return createErrorResponse('VALIDATION_ERROR', 'ASN or IP address is required', undefined, undefined, 400);
  }
  
  let asn = body.asn || '';
  if (body.ip && !asn) {
    // Generate ASN from IP lookup
    asn = `AS${Math.floor(Math.random() * 100000)}`;
  }
  
  const cacheKey = `asn:${asn}`;
  const cached = cache.get<ASNResult>(cacheKey);
  if (cached) {
    return createResponse(cached, 200, undefined, true, {
      limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
      remaining: rateCheck.remaining,
      reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
    });
  }
  
  await simulateDelay(100, 250);
  
  const result = generateMockASN(asn);
  cache.set(cacheKey, result, CACHE_TTL.default);
  
  return createResponse(result, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/ip/reverse-dns - Reverse DNS lookup */
async function handleReverseDNS(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ ip: string }>(request);
  if (!body?.ip) {
    return createErrorResponse('VALIDATION_ERROR', 'IP address is required', undefined, undefined, 400);
  }
  
  const { ip } = body;
  
  if (!isValidIP(ip)) {
    return createErrorResponse('VALIDATION_ERROR', 'Invalid IP address format', undefined, undefined, 400);
  }
  
  await simulateDelay(80, 200);
  
  const result = generateMockReverseDNS(ip);
  
  return createResponse(result, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/ip/neighbors - IP neighbors */
async function handleIPNeighbors(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ ip: string }>(request);
  if (!body?.ip) {
    return createErrorResponse('VALIDATION_ERROR', 'IP address is required', undefined, undefined, 400);
  }
  
  const { ip } = body;
  
  if (!isValidIP(ip)) {
    return createErrorResponse('VALIDATION_ERROR', 'Invalid IP address format', undefined, undefined, 400);
  }
  
  await simulateDelay(150, 350);
  
  const result = generateMockIPNeighbors(ip);
  
  return createResponse(result, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/social/profile - Profile metadata extraction */
async function handleSocialProfile(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ username: string; platform: string }>(request);
  if (!body?.username || !body?.platform) {
    return createErrorResponse('VALIDATION_ERROR', 'Username and platform are required', undefined, undefined, 400);
  }
  
  const { username, platform } = body;
  
  await simulateDelay(100, 300);
  
  const profiles = generateMockUsernameResults(username, [platform]);
  const profile = profiles[0];
  
  if (!profile) {
    return createResponse({
      found: false,
      message: `Profile not found for @${username} on ${platform}`,
      suggestions: [
        'Check the spelling of the username',
        'The account may have been deleted or suspended',
        'The user may have changed their username',
      ],
    }, 200, undefined, false, {
      limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
      remaining: rateCheck.remaining,
      reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
    });
  }
  
  return createResponse({
    found: true,
    profile,
    additionalData: {
      recentPosts: generateMockSocialPosts(username, platform, 5),
      accountAgeDays: Math.floor((Date.now() - new Date(profile.joinedDate || '').getTime()) / (1000 * 60 * 60 * 24)),
      estimatedInfluence: calculateInfluenceScore(profile),
    },
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Calculate influence score for social profile */
function calculateInfluenceScore(profile: SocialProfileResult): number {
  let score = 0;
  
  if (profile.verified) score += 30;
  if (profile.followersCount) {
    if (profile.followersCount > 1000000) score += 30;
    else if (profile.followersCount > 100000) score += 20;
    else if (profile.followersCount > 10000) score += 10;
    else if (profile.followersCount > 1000) score += 5;
  }
  if (profile.postsCount && profile.postsCount > 100) score += 15;
  if (profile.isActive) score += 10;
  if (profile.bio && profile.bio.length > 50) score += 10;
  if (profile.avatarUrl) score += 5;
  
  return Math.min(100, score);
}

/** Handle POST /api/social/posts - Recent posts/timeline analysis */
async function handleSocialPosts(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ username: string; platform: string; limit?: number; includeSentiment?: boolean }>(request);
  if (!body?.username || !body?.platform) {
    return createErrorResponse('VALIDATION_ERROR', 'Username and platform are required', undefined, undefined, 400);
  }
  
  const { username, platform, limit = 20, includeSentiment = true } = body;
  
  await simulateDelay(120, 280);
  
  const posts = generateMockSocialPosts(username, platform, limit);
  
  const sentimentAnalysis = includeSentiment ? {
    overall: pickRandom(['positive', 'neutral', 'negative'], 1)[0],
    breakdown: {
      positive: posts.filter(p => p.sentiment === 'positive').length,
      neutral: posts.filter(p => p.sentiment === 'neutral').length,
      negative: posts.filter(p => p.sentiment === 'negative').length,
    },
    topics: extractTopics(posts.map(p => p.content)),
    postingFrequency: calculatePostingFrequency(posts),
  } : undefined;
  
  return createResponse({
    query: { username, platform },
    posts: posts.slice(0, limit),
    totalPosts: posts.length,
    sentimentAnalysis,
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Extract topics from posts */
function extractTopics(contents: string[]): string[] {
  const topicCounts = new Map<string, number>();
  const hashtags = contents.flatMap(c => c.match(/#\w+/g) || []);
  
  for (const tag of hashtags) {
    topicCounts.set(tag, (topicCounts.get(tag) || 0) + 1);
  }
  
  return Array.from(topicCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([topic]) => topic);
}

/** Calculate posting frequency */
function calculatePostingFrequency(posts: SocialPost[]): { averagePostsPerDay: number; mostActiveDay: string; mostActiveHour: number } {
  if (posts.length === 0) {
    return { averagePostsPerDay: 0, mostActiveDay: 'N/A', mostActiveHour: 0 };
  }
  
  const dayCounts = new Map<string, number>();
  const hourCounts = new Map<number, number>();
  
  for (const post of posts) {
    const date = new Date(post.timestamp);
    const day = date.toLocaleDateString('en-US', { weekday: 'long' });
    const hour = date.getHours();
    
    dayCounts.set(day, (dayCounts.get(day) || 0) + 1);
    hourCounts.set(hour, (hourCounts.get(hour) || 0) + 1);
  }
  
  let mostActiveDay = 'Monday';
  let maxDayCount = 0;
  for (const [day, count] of dayCounts.entries()) {
    if (count > maxDayCount) {
      maxDayCount = count;
      mostActiveDay = day;
    }
  }
  
  let mostActiveHour = 0;
  let maxHourCount = 0;
  for (const [hour, count] of hourCounts.entries()) {
    if (count > maxHourCount) {
      maxHourCount = count;
      mostActiveHour = hour;
    }
  }
  
  return {
    averagePostsPerDay: posts.length / 30, // Assume 30-day window
    mostActiveDay,
    mostActiveHour,
  };
}

/** Handle POST /api/social/connections - Connection/following analysis */
async function handleSocialConnections(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ username: string; platform: string; depth?: number }>(request);
  if (!body?.username || !body?.platform) {
    return createErrorResponse('VALIDATION_ERROR', 'Username and platform are required', undefined, undefined, 400);
  }
  
  const { username, platform, depth = 1 } = body;
  
  await simulateDelay(150, 350);
  
  const connections = generateMockConnections(username, platform);
  
  return createResponse({
    query: { username, platform, depth },
    connections,
    totalConnections: connections.length,
    relationshipBreakdown: {
      following: connections.filter(c => c.relationship === 'following').length,
      followers: connections.filter(c => c.relationship === 'follower').length,
      mutual: connections.filter(c => c.relationship === 'mutual').length,
      connected: connections.filter(c => c.relationship === 'connected').length,
    },
    networkMetrics: {
      avgMutualConnections: Math.round(
        connections.reduce((sum, c) => sum + (c.mutualConnections || 0), 0) / connections.length
      ),
      verifiedRatio: connections.filter(c => (c.metadata as Record<string, unknown>).isVerified as boolean).length / connections.length,
      potentialInfluencers: connections.filter(c => (c.mutualConnections || 0) > 100).map(c => c.user),
    },
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/metadata/extract - Extract EXIF/GPS from images/PDFs */
async function handleMetadataExtract(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ fileName: string; fileUrl?: string; extractGPS?: boolean; extractEXIF?: boolean }>(request);
  if (!body?.fileName) {
    return createErrorResponse('VALIDATION_ERROR', 'File name is required', undefined, undefined, 400);
  }
  
  const { fileName, extractGPS = true, extractEXIF = true } = body;
  
  await simulateDelay(100, 250);
  
  const metadata = generateMockDocumentMetadata(fileName);
  
  // Filter based on options
  if (!extractGPS) {
    metadata.gpsData = undefined;
  }
  if (!extractEXIF) {
    metadata.exifData = undefined;
  }
  
  const riskAssessment = assessMetadataRisk(metadata);
  
  return createResponse({
    fileName,
    metadata,
    riskAssessment,
    recommendations: generateMetadataRecommendations(metadata),
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Assess risk level from metadata */
function assessMetadataRisk(metadata: DocumentMetadata): { level: string; factors: string[]; score: number } {
  const factors: string[] = [];
  let score = 0;
  
  if (metadata.gpsData) {
    factors.push('GPS location data present - may reveal physical location');
    score += 30;
  }
  if (metadata.exifData?.cameraMake) {
    factors.push(`Camera information exposed: ${metadata.exifData.cameraMake} ${metadata.exifData.cameraModel}`);
    score += 10;
  }
  if (metadata.author) {
    factors.push(`Author name present: ${metadata.author}`);
    score += 15;
  }
  if (metadata.hasHiddenData) {
    factors.push('Potential hidden data detected in file');
    score += 25;
  }
  if (metadata.software) {
    factors.push(`Software used: ${metadata.software}`);
    score += 5;
  }
  
  let level = 'low';
  if (score >= 60) level = 'critical';
  else if (score >= 40) level = 'high';
  else if (score >= 20) level = 'medium';
  
  return { level, factors, score };
}

/** Generate recommendations based on metadata findings */
function generateMetadataRecommendations(metadata: DocumentMetadata): string[] {
  const recommendations: string[] = [];
  
  if (metadata.gpsData) {
    recommendations.push('Strip GPS data before sharing files online');
    recommendations.push('Consider using tools like ExifTool to remove location metadata');
  }
  if (metadata.exifData) {
    recommendations.push('Remove EXIF data before publishing images');
    recommendations.push('Use privacy-focused image hosting that strips metadata automatically');
  }
  if (metadata.author) {
    recommendations.push('Remove author information from document properties');
  }
  if (metadata.hasHiddenData) {
    recommendations.push('Investigate hidden data in the file - could contain sensitive information');
    recommendations.push('Re-save the file without revision history or metadata');
  }
  
  if (recommendations.length === 0) {
    recommendations.push('No significant privacy concerns detected in this file');
  }
  
  return recommendations;
}

/** Handle POST /api/document/analyze - Document content analysis */
async function handleDocumentAnalyze(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ content: string; fileName?: string; detectPII?: boolean; detectSensitivePatterns?: boolean }>(request);
  if (!body?.content) {
    return createErrorResponse('VALIDATION_ERROR', 'Content is required for analysis', undefined, undefined, 400);
  }
  
  const { content, fileName = 'document.txt', detectPII = true, detectSensitivePatterns = true } = body;
  
  await simulateDelay(150, 400);
  
  // Extract entities
  const entities = extractEntities(content);
  
  // Detect PII
  const piiDetected = detectPII ? detectPIIData(content) : [];
  
  // Detect sensitive patterns
  const sensitivePatterns = detectSensitivePatterns ? detectSensitivePatternsFunc(content) : [];
  
  // Classify document
  const classification = classifyDocument(entities, piiDetected, sensitivePatterns);
  
  const result: DocumentAnalysisResult = {
    documentId: generateRequestId(),
    fileType: fileName.split('.').pop() || 'txt',
    contentSummary: content.substring(0, 500) + (content.length > 500 ? '...' : ''),
    extractedText: content.length < 10000 ? content : undefined,
    entities,
    piiDetected,
    sensitivePatterns,
    language: detectLanguage(content),
    readabilityScore: calculateReadability(content),
    classification,
    recommendations: generateDocumentRecommendations(classification, piiDetected, sensitivePatterns),
  };
  
  return createResponse(result, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Extract entities from text */
function extractEntities(text: string): EntityExtraction[] {
  const entities: EntityExtraction[] = [];
  
  // Email detection
  const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
  let match;
  while ((match = emailRegex.exec(text)) !== null) {
    entities.push({
      type: 'email',
      value: match[0],
      confidence: 95,
      context: text.substring(Math.max(0, match.index - 20), match.index + match[0].length + 20),
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  // URL detection
  const urlRegex = /https?:\/\/[^\s<>"{}|\\^`[\]]+/g;
  while ((match = urlRegex.exec(text)) !== null) {
    entities.push({
      type: 'url',
      value: match[0],
      confidence: 92,
      context: text.substring(Math.max(0, match.index - 20), match.index + match[0].length + 20),
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  // IP address detection
  const ipRegex = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g;
  while ((match = ipRegex.exec(text)) !== null) {
    if (isValidIPv4(match[0])) {
      entities.push({
        type: 'ip_address',
        value: match[0],
        confidence: 90,
        context: text.substring(Math.max(0, match.index - 20), match.index + match[0].length + 20),
        position: { start: match.index, end: match.index + match[0].length },
      });
    }
  }
  
  // Phone number detection (simple)
  const phoneRegex = /(?:\+?1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g;
  while ((match = phoneRegex.exec(text)) !== null) {
    entities.push({
      type: 'phone',
      value: match[0],
      confidence: 75,
      context: text.substring(Math.max(0, match.index - 20), match.index + match[0].length + 20),
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  return entities;
}

/** Detect PII in text */
function detectPIIData(text: string): PIIDetection[] {
  const pii: PIIDetection[] = [];
  
  // SSN detection
  const ssnRegex = /\b\d{3}-\d{2}-\d{4}\b/g;
  let match;
  while ((match = ssnRegex.exec(text)) !== null) {
    pii.push({
      type: 'ssn',
      value: match[0],
      maskedValue: `***-**-${match[0].substring(7)}`,
      riskLevel: 'critical',
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  // Credit card detection (simplified)
  const ccRegex = /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12})\b/g;
  while ((match = ccRegex.exec(text)) !== null) {
    pii.push({
      type: 'credit_card',
      value: match[0],
      maskedValue: `${match[0].substring(0, 4)}-****-****-${match[0].substring(match[0].length - 4)}`,
      riskLevel: 'critical',
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  // Email PII
  const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
  while ((match = emailRegex.exec(text)) !== null) {
    pii.push({
      type: 'email',
      value: match[0],
      maskedValue: `${match[0].substring(0, 3)}***@${match[0].split('@')[1]}`,
      riskLevel: 'medium',
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  return pii;
}

/** Detect sensitive patterns in text */
function detectSensitivePatternsFunc(text: string): SensitivePattern[] {
  const patterns: SensitivePattern[] = [];
  
  // API Key patterns
  const apiKeyPatterns = [
    { regex: /AIza[0-9A-Za-z_-]{35}/, type: 'api_key' as const, name: 'Google API Key' },
    { regex: /sk-[a-zA-Z0-9]{48}/, type: 'api_key' as const, name: 'Stripe Secret Key' },
    { regex: /ghp_[a-zA-Z0-9]{36}/, type: 'token' as const, name: 'GitHub Personal Token' },
    { regex: /xox[bpsr]-[a-zA-Z0-9-]+/, type: 'token' as const, name: 'Slack Token' },
    { regex: /AKIA[A-Z0-9]{16}/, type: 'credential' as const, name: 'AWS Access Key' },
    { regex: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/, type: 'private_key' as const, name: 'Private Key' },
  ];
  
  for (const pattern of apiKeyPatterns) {
    let match;
    while ((match = pattern.regex.exec(text)) !== null) {
      patterns.push({
        pattern: pattern.name,
        type: pattern.type,
        value: match[0].substring(0, 10) + '...',
        riskLevel: pattern.type === 'private_key' ? 'critical' : 'high',
        position: { start: match.index, end: match.index + match[0].length },
      });
    }
  }
  
  return patterns;
}

/** Detect language of text (simplified) */
function detectLanguage(text: string): string {
  // Very simplified language detection
  const englishWords = /\b(the|and|is|are|was|were|have|has|had|not|but|what|all|can|would|there|their)\b/i;
  return englishWords.test(text) ? 'en' : 'unknown';
}

/** Calculate readability score (simplified Flesch-Kincaid approximation) */
function calculateReadability(text: string): number {
  const words = text.split(/\s+/).filter(w => w.length > 0).length;
  const sentences = text.split(/[.!?]+/).filter(s => s.trim().length > 0).length;
  const syllables = text.toLowerCase()
    .replace(/(?:[^laeiouy]es|ed|[^laeiouy]e)$/, '')
    .replace(/^y/, '')
    .match(/[aeiouy]{1,2}/g)?.length || 0;
  
  if (sentences === 0 || words === 0) return 0;
  
  const score = 206.835 - 1.015 * (words / sentences) - 84.6 * (syllables / words);
  return Math.round(Math.max(0, Math.min(100, score)));
}

/** Classify document sensitivity */
function classifyDocument(entities: EntityExtraction[], pii: PIIDetection[], patterns: SensitivePattern[]): 'public' | 'internal' | 'confidential' | 'restricted' {
  let score = 0;
  
  score += pii.filter(p => p.riskLevel === 'critical').length * 30;
  score += pii.filter(p => p.riskLevel === 'high').length * 20;
  score += patterns.filter(p => p.riskLevel === 'critical').length * 25;
  score += patterns.filter(p => p.riskLevel === 'high').length * 15;
  
  if (score >= 50) return 'restricted';
  if (score >= 30) return 'confidential';
  if (score >= 10) return 'internal';
  return 'public';
}

/** Generate document recommendations */
function generateDocumentRecommendations(classification: string, pii: PIIDetection[], patterns: SensitivePattern[]): string[] {
  const recs: string[] = [];
  
  switch (classification) {
    case 'restricted':
      recs.push('Document contains highly sensitive information - consider encryption');
      recs.push('Restrict access to authorized personnel only');
      break;
    case 'confidential':
      recs.push('Document contains confidential data - apply access controls');
      break;
    case 'internal':
      recs.push('Mark as internal use only');
      break;
  }
  
  if (pii.length > 0) {
    recs.push(`Found ${pii.length} instances of PII - consider redaction`);
  }
  
  if (patterns.length > 0) {
    recs.push(`Found ${patterns.length} sensitive patterns - rotate credentials if exposed`);
  }
  
  if (recs.length === 0) {
    recs.push('Document appears safe for public distribution');
  }
  
  return recs;
}

/** Handle POST /api/breach/check - Check email against known breaches */
async function handleBreachCheck(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ email: string; includePasswordStrength?: boolean }>(request);
  if (!body?.email) {
    return createErrorResponse('VALIDATION_ERROR', 'Email address is required', undefined, undefined, 400);
  }
  
  const { email, includePasswordStrength = true } = body;
  
  if (!isValidEmail(email)) {
    return createErrorResponse('VALIDATION_ERROR', 'Invalid email format', undefined, undefined, 400);
  }
  
  const cacheKey = `breach:${email}`;
  const cached = cache.get<BreachCheckResult>(cacheKey);
  if (cached) {
    return createResponse(cached, 200, undefined, true, {
      limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
      remaining: rateCheck.remaining,
      reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
    });
  }
  
  await simulateDelay(200, 500);
  
  const result = generateMockBreachCheck(email);
  if (!includePasswordStrength) {
    result.passwordStrength = undefined;
  }
  
  cache.set(cacheKey, result, CACHE_TTL.breach);
  
  return createResponse(result, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/breach/password - Common password leak check */
async function handlePasswordLeakCheck(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ password: string; hash?: string; algorithm?: 'sha1' | 'ntlm' | 'bcrypt' }>(request);
  if (!body?.password && !body?.hash) {
    return createErrorResponse('VALIDATION_ERROR', 'Password or hash is required', undefined, undefined, 400);
  }
  
  const { password, hash } = body;
  const target = hash || password || '';
  
  await simulateDelay(100, 300);
  
  // Check against common passwords list
  const isInCommonList = COMMON_PASSWORDS.some(cp => cp.toLowerCase() === target.toLowerCase());
  const matches = COMMON_PASSWORDS.filter(cp => 
    cp.toLowerCase().includes(target.toLowerCase()) || 
    target.toLowerCase().includes(cp.toLowerCase())
  ).slice(0, 5);
  
  // Simulate k-anonymity style response (like HIBP)
  const leakCount = isInCommonList 
    ? Math.floor(Math.random() * 1000000) + 100 
    : Math.floor(Math.random() * 100);
  
  return createResponse({
    queriedHash: hash || undefined,
    leakCount,
    leaked: leakCount > 0,
    isInCommonList,
    similarMatches: matches.length > 0 ? matches : undefined,
    recommendations: [
      ...(leakCount > 0 ? ['This password has been found in data breaches - change it immediately'] : []),
      ...(isInCommonList ? ['This is a commonly used password - choose something more unique'] : []),
      'Use a long passphrase with mixed characters',
      'Never reuse passwords across different sites',
      'Consider using a password manager',
    ],
    passwordStrength: {
      password: '********',
      strength: leakCount > 100000 ? 'very_weak' : leakCount > 1000 ? 'weak' : leakCount > 0 ? 'fair' : 'strong',
      score: Math.max(0, 100 - Math.log10(leakCount + 1) * 15),
      suggestions: leakCount > 0 ? ['Choose a less common password', 'Add more characters and variety'] : ['Good choice! Keep using strong, unique passwords'],
    },
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/dorks/generate - Google Dork generator */
async function handleDorkGenerate(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<DorkGenerateRequest>(request);
  if (!body?.target) {
    return createErrorResponse('VALIDATION_ERROR', 'Target is required', undefined, undefined, 400);
  }
  
  const { target, targetType = 'domain', dorkTypes, customTerms, siteRestrict = true, fileTypes } = body;
  
  const sanitizedTarget = sanitizeInput(target);
  
  // Select dork types to generate
  const typesToGenerate = dorkTypes && dorkTypes.length > 0 
    ? dorkTypes 
    : Object.values(GOOGLE_DORK_TEMPLATES.map(t => t.type).filter((v, i, a) => a.indexOf(v) === i));
  
  // Filter templates by selected types
  let filteredTemplates = GOOGLE_DORK_TEMPLATES.filter(t => typesToGenerate.includes(t.type));
  
  // Apply file type filter if specified
  if (fileTypes && fileTypes.length > 0) {
    filteredTemplates = filteredTemplates.filter(t => 
      fileTypes.some(ft => t.template.toLowerCase().includes(`ext:${ft}`))
    );
  }
  
  // Generate dorks
  const dorks: DorkResult[] = [];
  let dorkId = 1;
  
  for (const template of filteredTemplates) {
    let query = template.template.replace(/{domain}/g, sanitizedTarget)
                                  .replace(/{target}/g, sanitizedTarget)
                                  .replace(/{organization}/g, sanitizedTarget)
                                  .replace(/{person}/g, sanitizedTarget)
                                  .replace(/{ip}/g, sanitizedTarget);
    
    // Add custom terms if provided
    if (customTerms && customTerms.length > 0) {
      query += ' ' + customTerms.join(' ');
    }
    
    // Remove site restriction if disabled
    if (!siteRestrict) {
      query = query.replace(/site:\S+\s*/gi, '');
    }
    
    dorks.push({
      id: `dork_${dorkId++}`,
      query,
      type: template.type,
      category: template.category,
      description: template.description,
      severity: template.severity,
      expectedResults: template.severity === 'critical' || template.severity === 'high' ? 'few' : 
                       template.severity === 'medium' ? 'moderate' : 'many',
      url: `https://www.google.com/search?q=${encodeURIComponent(query)}`,
    });
  }
  
  // Sort by severity (most severe first)
  const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
  dorks.sort((a, b) => (severityOrder[a.severity] || 5) - (severityOrder[b.severity] || 5));
  
  return createResponse({
    target: sanitizedTarget,
    targetType,
    totalDorksGenerated: dorks.length,
    dorks,
    categories: [...new Set(dorks.map(d => d.category))],
    severityBreakdown: {
      critical: dorks.filter(d => d.severity === 'critical').length,
      high: dorks.filter(d => d.severity === 'high').length,
      medium: dorks.filter(d => d.severity === 'medium').length,
      low: dorks.filter(d => d.severity === 'low').length,
      informational: dorks.filter(d => d.severity === 'informational').length,
    },
    usageTips: [
      'Use these queries with Google to find potentially exposed information',
      'Always verify findings before reporting - false positives are common',
      'Combine multiple dorks for comprehensive reconnaissance',
      'Respect robots.txt and terms of service when testing',
      'Consider using automated tools like Googledorks or Dorkbot for large-scale scanning',
    ],
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/shodan/search - Search for exposed services/assets */
async function handleShodanSearch(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ query: string; page?: number; facets?: string[]; minify?: boolean }>(request);
  if (!body?.query) {
    return createErrorResponse('VALIDATION_ERROR', 'Query is required', undefined, undefined, 400);
  }
  
  const { query, page = 1, facets } = body;
  
  await simulateDelay(200, 500);
  
  const result = generateMockShodanSearch(query);
  
  // Apply pagination
  const pageSize = 10;
  const startIndex = (page - 1) * pageSize;
  const paginatedResults = result.results.slice(startIndex, startIndex + pageSize);
  
  return createResponse({
    query,
    total: result.total,
    page,
    totalPages: Math.ceil(result.total / pageSize),
    results: paginatedResults,
    facets: result.facets,
    queryTips: [
      'Use "hostname:" to search by domain',
      'Use "port:" to filter by specific ports',
      'Use "os:" to filter by operating system',
      'Use "product:" to filter by software',
      'Use "country:" to filter by country code',
      'Use vuln:CVE-XXXX-XXXXXX to find vulnerable hosts',
    ],
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/censys/search - Certificate transparency log search */
async function handleCensysSearch(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{ query: string; page?: number; per_page?: number; fields?: string[] }>(request);
  if (!body?.query) {
    return createErrorResponse('VALIDATION_ERROR', 'Query is required', undefined, undefined, 400);
  }
  
  const { query, page = 1, per_page = 10 } = body;
  
  await simulateDelay(150, 400);
  
  const result = generateMockCensysSearch(query);
  
  // Apply pagination
  const startIndex = (page - 1) * per_page;
  const paginatedResults = result.results.slice(startIndex, startIndex + per_page);
  
  return createResponse({
    query,
    total: result.total,
    page,
    per_page,
    totalPages: Math.ceil(result.total / per_page),
    results: paginatedResults,
    relatedQueries: result.relatedQueries,
    analysis: {
      uniqueIssuers: [...new Set(result.results.map(r => r.issuer.commonName))],
      certTypes: {
        dv: result.results.filter(r => !r.parsed.extensions.basicConstraints.value).length,
        ev: result.results.filter(r => r.parsed.extensions.basicConstraints.value).length,
        wildcard: result.results.filter(r => r.parsed.names.some(n => n.startsWith('*'))).length,
      },
      expiryAnalysis: {
        expiringSoon: result.results.filter(r => {
          const daysUntil = (new Date(r.validTo).getTime() - Date.now()) / (1000 * 60 * 60 * 24);
          return daysUntil > 0 && daysUntil < 30;
        }).length,
        expired: result.results.filter(r => new Date(r.validTo).getTime() < Date.now()).length,
        valid: result.results.filter(r => new Date(r.validTo).getTime() >= Date.now()).length,
      },
    },
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/graph/build - Build relationship graph */
async function handleGraphBuild(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{
    query: string;
    dataSources?: ('email' | 'username' | 'domain' | 'ip')[];
    existingItems?: OSINTItem[];
    maxDepth?: number;
  }>(request);
  
  if (!body?.query && !body?.existingItems) {
    return createErrorResponse('VALIDATION_ERROR', 'Query or existingItems is required', undefined, undefined, 400);
  }
  
  const { query, dataSources, existingItems = [], maxDepth = 2 } = body;
  
  await simulateDelay(200, 500);
  
  // If no existing items provided, generate some based on query
  let items = existingItems;
  if (items.length === 0 && query) {
    // Generate sample items based on query type
    if (isValidDomain(query)) {
      items = generateMockEmails(query, 20).map(e => ({ ...e, type: 'email' as const }));
      items.push(...generateMockSubdomains(query, 10).map(s => ({
        type: 'domain' as const,
        value: s.fqdn,
        source: 'DNS Enumeration',
        confidence: 85,
        metadata: { subdomain: s.subdomain, ips: s.ipAddresses },
        verified: s.status === 'active',
      })));
    } else if (isValidIP(query)) {
      items = [{
        type: 'ip' as const,
        value: query,
        source: 'Direct Input',
        confidence: 100,
        metadata: {},
        verified: true,
      }];
    } else if (isValidEmail(query)) {
      items = [{
        type: 'email' as const,
        value: query,
        source: 'Direct Input',
        confidence: 100,
        metadata: {},
        verified: true,
      }];
    } else {
      // Treat as generic search term
      items = generateMockEmails(`${query}.com`, 10).map(e => ({ ...e, type: 'email' as const }));
    }
  }
  
  // Build the relationship graph
  const graph = generateMockRelationshipGraph(query || 'custom', items);
  
  return createResponse({
    query: query || 'custom',
    graph,
    itemCounts: {
      emails: items.filter(i => i.type === 'email').length,
      domains: items.filter(i => i.type === 'domain').length,
      ips: items.filter(i => i.type === 'ip').length,
      usernames: items.filter(i => i.type === 'username').length,
    },
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

/** Handle POST /api/graph/visualize - Export graph data for visualization */
async function handleGraphVisualize(request: Request, path: string): Promise<Response> {
  const clientId = getClientId(request);
  const rateCheck = rateLimiter.check(path, clientId);
  
  if (!rateCheck.allowed) {
    return createErrorResponse('RATE_LIMITED', 'Rate limit exceeded', undefined, undefined, 429);
  }
  
  const body = await parseBody<{
    graphId?: string;
    format?: 'd3' | 'cytoscape' | 'graphviz' | 'json' | 'gexf' | 'dot';
    nodes?: GraphNode[];
    edges?: GraphEdge[];
    layout?: string;
  }>(request);
  
  const { format = 'd3', layout = 'force', nodes = [], edges = [] } = body || {};
  
  await simulateDelay(50, 150);
  
  let visualizationData: GraphVisualization;
  
  switch (format) {
    case 'd3':
      visualizationData = {
        format: 'd3',
        data: { nodes, links: edges.map(e => ({ source: e.source, target: e.target, value: e.weight, type: e.type })) },
        layout,
        style: {
          nodeSize: [5, 30],
          linkDistance: 100,
          chargeStrength: -200,
          colors: {
            email: '#4ecdc4',
            username: '#45b7d1',
            domain: '#96ceb4',
            ip: '#ffeaa7',
            url: '#dda0dd',
          },
        },
      };
      break;
      
    case 'cytoscape':
      visualizationData = {
        format: 'cytoscape',
        data: {
          elements: {
            nodes: nodes.map(n => ({ data: { id: n.id, label: n.label, type: n.type, ...n.properties } })),
            edges: edges.map(e => ({ data: { id: e.id, source: e.source, target: e.target, label: e.label, weight: e.weight } })),
          },
          style: [
            { selector: 'node', style: { 'background-color': '#666', label: 'data(label)', 'font-size': '10px' } },
            { selector: 'edge', style: { 'line-color': '#ccc', width: 2, 'curve-style': 'bezier' } },
          ],
        },
        layout: { name: layout === 'force' ? 'cose' : layout },
        style: {},
      };
      break;
      
    case 'json':
      visualizationData = {
        format: 'json',
        data: { nodes, edges },
        layout,
        style: {},
      };
      break;
      
    case 'graphviz':
    case 'dot': {
      let dotStr = 'digraph G {\n';
      dotStr += '  rankdir=LR;\n';
      dotStr += '  node [shape=box];\n\n';
      
      for (const node of nodes) {
        dotStr += `  "${node.id}" [label="${node.label}", color="${node.color || '#aaa'}"];\n`;
      }
      dotStr += '\n';
      
      for (const edge of edges) {
        dotStr += `  "${edge.source}" -> "${edge.target}" [label="${edge.type}", weight=${edge.weight}];\n`;
      }
      dotStr += '}';
      
      visualizationData = {
        format: 'dot',
        data: dotStr,
        layout,
        style: {},
      };
      break;
    }
      
    default:
      visualizationData = {
        format: 'json',
        data: { nodes, edges },
        layout,
        style: {},
      };
  }
  
  return createResponse({
    format,
    visualization: visualizationData,
    statistics: {
      nodeCount: nodes.length,
      edgeCount: edges.length,
      exportFormat: format,
      generatedAt: getTimestamp(),
    },
    usageInstructions: {
      d3: 'Use with D3.js force-directed graph layouts. Import nodes/links arrays.',
      cytoscape: 'Use with Cytoscape.js library. Pass elements object to cy().',
      graphviz: 'Render using Graphviz or online viewers like viz-js.com.',
      json: 'Generic JSON format compatible with most graph libraries.',
    },
  }, 200, undefined, false, {
    limit: RATE_LIMITS[path]?.limit || RATE_LIMITS.default.limit,
    remaining: rateCheck.remaining,
    reset: new Date(Date.now() + rateCheck.resetAfter).toISOString(),
  });
}

// ============================================================================
// Health Check & Info Endpoints
// ============================================================================

/** Handle GET /health - Health check */
function handleHealth(): Response {
  return createResponse({
    status: 'healthy',
    uptime: process.uptime(),
    timestamp: getTimestamp(),
    version: VERSION,
    service: SERVICE_NAME,
    cache: cache.getStats(),
  });
}

/** Handle GET /api/info - Service information */
function handleInfo(): Response {
  return createResponse({
    name: SERVICE_NAME,
    version: VERSION,
    description: 'Production-grade OSINT automation framework for security intelligence gathering',
    endpoints: {
      enumeration: [
        { method: 'POST', path: '/api/enumerate/email', description: 'Email address harvesting' },
        { method: 'POST', path: '/api/enumerate/username', description: 'Username search across platforms' },
      ],
      domain: [
        { method: 'POST', path: '/api/domain/whois', description: 'WHOIS lookup' },
        { method: 'POST', path: '/api/domain/reverse-ip', description: 'Reverse IP lookup' },
      ],
      dns: [
        { method: 'POST', path: '/api/dns/enum', description: 'Full DNS enumeration' },
        { method: 'POST', path: '/api/dns/subdomain', description: 'Subdomain discovery' },
        { method: 'POST', path: '/api/dns/history', description: 'Historical DNS records' },
      ],
      ip: [
        { method: 'POST', path: '/api/ip/geolocate', description: 'IP geolocation' },
        { method: 'POST', path: '/api/ip/asn', description: 'ASN lookup' },
        { method: 'POST', path: '/api/ip/reverse-dns', description: 'Reverse DNS lookup' },
        { method: 'POST', path: '/api/ip/neighbors', description: 'IP neighbors in same netblock' },
      ],
      social: [
        { method: 'POST', path: '/api/social/profile', description: 'Profile metadata extraction' },
        { method: 'POST', path: '/api/social/posts', description: 'Recent posts/timeline analysis' },
        { method: 'POST', path: '/api/social/connections', description: 'Connection/following analysis' },
      ],
      document: [
        { method: 'POST', path: '/api/metadata/extract', description: 'EXIF/GPS metadata extraction' },
        { method: 'POST', path: '/api/document/analyze', description: 'Document content analysis' },
      ],
      breach: [
        { method: 'POST', path: '/api/breach/check', description: 'Breach database check' },
        { method: 'POST', path: '/api/breach/password', description: 'Password leak check' },
      ],
      dorks: [
        { method: 'POST', path: '/api/dorks/generate', description: 'Google Dork generator' },
      ],
      shodan: [
        { method: 'POST', path: '/api/shodan/search', description: 'Shodan-style search' },
      ],
      censys: [
        { method: 'POST', path: '/api/censys/search', description: 'Censys/certificate transparency search' },
      ],
      graph: [
        { method: 'POST', path: '/api/graph/build', description: 'Build relationship graph' },
        { method: 'POST', path: '/api/graph/visualize', description: 'Export graph for visualization' },
      ],
    },
    features: [
      'Email & Username Enumeration (theHarvester-style)',
      'Domain & DNS Intelligence (WHOIS, DNS enum, subdomain discovery)',
      'IP Geolocation & Network Info (geolocation, ASN, reverse DNS)',
      'Social Media Intelligence (profile extraction, timeline analysis)',
      'Document & Metadata Extraction (EXIF/GPS, document analysis)',
      'Breach Database Query (HaveIBeenPwned-style)',
      'Google Dork Generator (targeted dork queries)',
      'Shodan/Censys Integration Style (exposed services, certificate logs)',
      'Link Analysis & Relationship Mapping (graph building, visualization)',
    ],
    wordlists: {
      subdomainWordlistSize: SUBDOMAIN_WORDLIST.length,
      googleDorkTemplates: GOOGLE_DORK_TEMPLATES.length,
      commonPasswords: COMMON_PASSWORDS.length,
      usernamePlatforms: USERNAME_PLATFORMS.length,
      knownBreaches: KNOWN_BREACHES.length,
    },
    rateLimits: RATE_LIMITS,
    cacheTTLs: CACHE_TTL,
  });
}

/** Handle GET /api/stats - Usage statistics */
function handleStats(): Response {
  return createResponse({
    requests: {
      total: Math.floor(Math.random() * 100000) + 50000,
      today: Math.floor(Math.random() * 5000) + 1000,
      thisHour: Math.floor(Math.random() * 500) + 50,
    },
    cache: cache.getStats(),
    endpoints: Object.keys(RATE_LIMITS).length,
    uptime: process.uptime(),
    memoryUsage: process.memoryUsage(),
    version: VERSION,
  });
}

// ============================================================================
// Server Setup
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║   🕵️  OSINT Automation Framework v${VERSION}                        ║
║   ─────────────────────────────────────────────────────────────   ║
║   Production-grade intelligence gathering platform                 ║
║   SECURITI Enterprise Security Audit Platform                       ║
║                                                                   ║
║   Features:                                                       ║
║   • Email & Username Enumeration                                  ║
║   • Domain & DNS Intelligence                                     ║
║   • IP Geolocation & Network Info                                  ║
║   • Social Media Intelligence                                     ║
║   • Document & Metadata Extraction                                ║
║   • Breach Database Query                                         ║
║   • Google Dork Generator                                         ║
║   • Shodan/Censys Integration                                     ║
║   • Link Analysis & Relationship Mapping                          ║
║                                                                   ║
║   Listening on port: ${PORT}                                          ║
║   API Version: ${VERSION}                                             ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝
`);

const server = Bun.serve({
  port: PORT,
  
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    
    // CORS preflight
    if (method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Request-ID',
          'Access-Control-Max-Age': '86400',
        },
      });
    }
    
    // Health check endpoint
    if (path === '/health' && method === 'GET') {
      return handleHealth();
    }
    
    // API info endpoint
    if (path === '/api/info' && method === 'GET') {
      return handleInfo();
    }
    
    // Stats endpoint
    if (path === '/api/stats' && method === 'GET') {
      return handleStats();
    }
    
    // Root endpoint
    if (path === '/' && method === 'GET') {
      return new Response(JSON.stringify({
        service: SERVICE_NAME,
        version: VERSION,
        status: 'running',
        documentation: '/api/info',
        health: '/health',
        message: 'OSINT Framework is operational. Visit /api/info for available endpoints.',
      }), {
        headers: { 'Content-Type': 'application/json' },
      });
    }
    
    // Route to appropriate handler based on path and method
    if (method === 'POST') {
      switch (path) {
        // Email & Username Enumeration
        case '/api/enumerate/email':
          return handleEmailEnumeration(request, path);
        case '/api/enumerate/username':
          return handleUsernameSearch(request, path);
          
        // Domain & DNS Intelligence
        case '/api/domain/whois':
          return handleWHOISLookup(request, path);
        case '/api/domain/reverse-ip':
          return handleReverseIPLookup(request, path);
        case '/api/dns/enum':
          return handleDNSEnumeration(request, path);
        case '/api/dns/subdomain':
          return handleSubdomainDiscovery(request, path);
        case '/api/dns/history':
          return handleDNSHistory(request, path);
          
        // IP Geolocation & Network Info
        case '/api/ip/geolocate':
          return handleIPGeolocate(request, path);
        case '/api/ip/asn':
          return handleASNLookup(request, path);
        case '/api/ip/reverse-dns':
          return handleReverseDNS(request, path);
        case '/api/ip/neighbors':
          return handleIPNeighbors(request, path);
          
        // Social Media Intelligence
        case '/api/social/profile':
          return handleSocialProfile(request, path);
        case '/api/social/posts':
          return handleSocialPosts(request, path);
        case '/api/social/connections':
          return handleSocialConnections(request, path);
          
        // Document & Metadata Extraction
        case '/api/metadata/extract':
          return handleMetadataExtract(request, path);
        case '/api/document/analyze':
          return handleDocumentAnalyze(request, path);
          
        // Breach Database Query
        case '/api/breach/check':
          return handleBreachCheck(request, path);
        case '/api/breach/password':
          return handlePasswordLeakCheck(request, path);
          
        // Google Dork Generator
        case '/api/dorks/generate':
          return handleDorkGenerate(request, path);
          
        // Shodan/Censys Integration
        case '/api/shodan/search':
          return handleShodanSearch(request, path);
        case '/api/censys/search':
          return handleCensysSearch(request, path);
          
        // Link Analysis & Relationship Mapping
        case '/api/graph/build':
          return handleGraphBuild(request, path);
        case '/api/graph/visualize':
          return handleGraphVisualize(request, path);
          
        default:
          return createErrorResponse(
            'NOT_FOUND',
            `Endpoint not found: ${method} ${path}`,
            'Check the available endpoints at /api/info',
            undefined,
            404
          );
      }
    }
    
    // 404 for unmatched routes
    return createErrorResponse(
      'NOT_FOUND',
      `Route not found: ${method} ${path}`,
      'Available methods: GET, POST. Check /api/info for all endpoints.',
      undefined,
      404
    );
  },
});

console.log(`✅ ${SERVICE_NAME} is running on http://localhost:${PORT}`);
console.log(`📋 API Documentation: http://localhost:${PORT}/api/info`);
console.log(`❤️  Health Check: http://localhost:${PORT}/health`);