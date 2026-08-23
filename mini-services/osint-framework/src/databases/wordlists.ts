/**
 * Wordlists for OSINT Operations
 * Contains subdomain lists, username patterns, common passwords, etc.
 */

// ============================================================================
// Subdomain Wordlists
// ============================================================================

/** Common subdomains to enumerate */
export const COMMON_SUBDOMAINS: string[] = [
  // Infrastructure
  'www', 'mail', 'email', 'web', 'smtp', 'pop', 'imap', 'ftp', 'sftp',
  'ssh', 'vpn', 'remote', 'gateway', 'firewall', 'router', 'switch',
  'dns', 'ns1', 'ns2', 'ns3', 'ns4', 'dns1', 'dns2',
  
  // Web services
  'app', 'api', 'v1', 'v2', 'dev', 'staging', 'test', 'qa', 'uat',
  'beta', 'alpha', 'demo', 'sandbox', 'preview', 'canary',
  'admin', 'portal', 'dashboard', 'panel', 'console', 'manage',
  'static', 'cdn', 'assets', 'media', 'images', 'img', 'video',
  'blog', 'news', 'forum', 'wiki', 'help', 'docs', 'documentation',
  'shop', 'store', 'cart', 'checkout', 'payment', 'pay',
  
  // Business
  'crm', 'erp', 'hr', 'intranet', 'extranet', 'partner', 'client',
  'support', 'helpdesk', 'ticket', 'service', 'status', 'health',
  'monitor', 'metrics', 'analytics', 'stats', 'reports', 'log',
  
  // Security
  'security', 'secure', 'ssl', 'vpn', 'auth', 'login', 'oauth',
  'sso', 'idp', 'identity', 'certificate', 'ca', 'pki',
  
  // Development
  'git', 'github', 'gitlab', 'ci', 'cd', 'jenkins', 'build',
  'deploy', 'release', 'repo', 'code', 'source', 'svn',
  'db', 'database', 'mysql', 'postgres', 'mongo', 'redis',
  'cache', 'memcache', 'elastic', 'search', 'kibana',
  
  // Communication
  'chat', 'meet', 'teams', 'slack', 'zoom', 'webinar',
  'newsletter', 'subscribe', 'unsubscribe', 'listserv',
  
  // Marketing
  'marketing', 'campaign', 'landing', 'promo', 'offer',
  'tracking', 'pixel', 'tag', 'ads', 'adserver',
  
  // Mobile/Apps
  'm', 'mobile', 'ios', 'android', 'app', 'download',
  'push', 'notification', 'fcm', 'apns',
  
  // Regional/Language specific
  'us', 'uk', 'eu', 'asia', 'cn', 'jp', 'de', 'fr', 'es',
  'en', 'de', 'fr', 'es', 'it', 'pt', 'ru', 'ar', 'zh',
  
  // Cloud providers
  'aws', 'azure', 'gcp', 'cloud', 'ec2', 's3', 'lambda',
];

/** Technical subdomains (more targeted) */
export const TECHNICAL_SUBDOMAINS: string[] = [
  'jenkins', 'jira', 'confluence', 'bitbucket', 'bamboo',
  'sonarqube', 'nexus', 'artifactory', 'docker', 'kubernetes',
  'k8s', 'swarm', 'nomad', 'consul', 'vault', 'terraform',
  'grafana', 'prometheus', 'alertmanager', 'thanos',
  'zabbix', 'nagios', 'icinga', 'sensu', 'datadog', 'newrelic',
  'splunk', 'sumologic', 'logstash', 'fluentd', 'filebeat',
  'rabbitmq', 'kafka', 'activemq', 'zeromq', 'nats',
  'phpmyadmin', 'pgadmin', 'adminer', 'redis-commander',
  'portainer', 'rancher', 'openshift', 'eks', 'gke', 'ake',
];

/** Subdomain permutations to generate */
export const SUBDOMAIN_PREFIXES: string[] = [
  'dev', 'test', 'stage', 'staging', 'prod', 'production',
  'new', 'old', 'legacy', 'backup', 'bak', 'temp', 'tmp',
  'int', 'ext', 'internal', 'external', 'pub', 'public', 'priv', 'private',
  'corp', 'corpnet', 'lab', 'labs', 'poc', 'demo', 'sample',
  '01', '02', '03', '1', '2', '3', '-', '_',
];

export const SUBDOMAIN_SUFFIXES: string[] = [
  '-01', '-02', '-1', '-2', '-new', '-old', '-v2', '-v3',
  '_01', '_02', '_1', '_2', '_new', '_old',
  '.internal', '.external', '.local', '.lan',
];

// ============================================================================
// Username Patterns & Wordlists
// ============================================================================

/** Common usernames to check across platforms */
export const COMMON_USERNAMES: string[] = {
  admin: true,
  administrator: true,
  root: true,
  test: true,
  guest: true,
  user: true,
  info: true,
  support: true,
  contact: true,
  help: true,
  sales: true,
  marketing: true,
  hr: true,
  it: true,
  security: true,
  webmaster: true,
  postmaster: true,
  hostmaster: true,
  abuse: true,
  noc: true,
} as unknown as string[];

/** Social media platforms for username search */
export const SOCIAL_PLATFORMS: Array<{
  name: string;
  urlPattern: string;
  method: 'get' | 'post';
  headers?: Record<string, string>;
}> = [
  { name: 'Twitter/X', urlPattern: 'https://twitter.com/{username}', method: 'get' },
  { name: 'Instagram', urlPattern: 'https://instagram.com/{username}', method: 'get' },
  { name: 'TikTok', urlPattern: 'https://tiktok.com/@{username}', method: 'get' },
  { name: 'GitHub', urlPattern: 'https://github.com/{username}', method: 'get' },
  { name: 'LinkedIn', urlPattern: 'https://linkedin.com/in/{username}', method: 'get' },
  { name: 'Reddit', urlPattern: 'https://reddit.com/user/{username}', method: 'get' },
  { name: 'YouTube', urlPattern: 'https://youtube.com/@{username}', method: 'get' },
  { name: 'Facebook', urlPattern: 'https://facebook.com/{username}', method: 'get' },
  { name: 'Pinterest', urlPattern: 'https://pinterest.com/{username}', method: 'get' },
  { name: 'Twitch', urlPattern: 'https://twitch.tv/{username}', method: 'get' },
  { name: 'Snapchat', urlPattern: 'https://snapchat.com/add/{username}', method: 'get' },
  { name: 'Telegram', urlPattern: 'https://t.me/{username}', method: 'get' },
  { name: 'Medium', urlPattern: 'https://medium.com/@{username}', method: 'get' },
  { name: 'Dev.to', urlPattern: 'https://dev.to/{username}', method: 'get' },
  { name: 'GitLab', urlPattern: 'https://gitlab.com/{username}', method: 'get' },
  { name: 'Bitbucket', urlPattern: 'https://bitbucket.org/{username}', method: 'get' },
  { name: 'Stack Overflow', urlPattern: 'https://stackoverflow.com/users/{username}', method: 'get' },
  { name: 'Docker Hub', urlPattern: 'https://hub.docker.com/u/{username}', method: 'get' },
  { name: 'Keybase', urlPattern: 'https://keybase.io/{username}', method: 'get' },
  { name: 'Gravatar', urlPattern: 'https://en.gravatar.com/{username}.json', method: 'get' },
  { name: 'Hacker News', urlPattern: 'https://news.ycombinator.com/user?id={username}', method: 'get' },
  { name: 'Product Hunt', urlPattern: 'https://producthunt.com/@{username}', method: 'get' },
  { name: 'Dribbble', urlPattern: 'https://dribbble.com/{username}', method: 'get' },
  { name: 'Behance', urlPattern: 'https://behance.net/{username}', method: 'get' },
  { name: 'SoundCloud', urlPattern: 'https://soundcloud.com/{username}', method: 'get' },
  { name: 'Spotify', urlPattern: 'https://open.spotify.com/user/{username}', method: 'get' },
  { name: 'Steam', urlPattern: 'https://steamcommunity.com/id/{username}', method: 'get' },
  { name: 'Discord (invite)', urlPattern: 'https://discord.com/users/{username}', method: 'get' },
];

// ============================================================================
// Email Pattern Templates
// ============================================================================

/** Common email naming patterns with examples */
export const EMAIL_PATTERNS: Array<{
  pattern: string;
  template: string;
  examples: string[];
  confidence: number;
}> = [
  { pattern: 'first.last', template: '{first}.{last}@{domain}', examples: ['john.doe@example.com'], confidence: 90 },
  { pattern: 'firstlast', template: '{first}{last}@{domain}', examples: ['johndoe@example.com'], confidence: 85 },
  { pattern: 'flast', template: '{f}{last}@{domain}', examples: ['jdoe@example.com'], confidence: 80 },
  { pattern: 'firstl', template: '{first}{l}@{domain}', examples: ['johnd@example.com'], confidence: 75 },
  { pattern: 'first.last1', template: '{first}.{last}@{domain}', examples: ['john.doe1@example.com'], confidence: 60 },
  { pattern: 'f.last', template: '{f}.{last}@{domain}', examples: ['j.doe@example.com'], confidence: 70 },
  { pattern: 'last.first', template: '{last}.{first}@{domain}', examples: ['doe.john@example.com'], confidence: 65 },
  { pattern: 'lastf', template: '{last}{f}@{domain}', examples: ['doej@example.com'], confidence: 60 },
  { pattern: '_firstlast_', template: '_{first}{last}_@{domain}', examples: ['_johndoe_@example.com'], confidence: 40 },
  { pattern: 'first-', template: '{first}-@{domain}', examples: ['john-@example.com'], confidence: 30 },
  { pattern: '-firstlast-', template: '-{first}{last}-@{domain}', examples: ['-johndoe-@example.com'], confidence: 20 },
];

// ============================================================================
// Common Passwords List (for breach simulation)
// ============================================================================

/** Top common passwords (for testing/simulation only) */
export const COMMON_PASSWORDS: string[] = [
  '123456', 'password', '123456789', '12345678', '1234567',
  '1234567890', 'qwerty', 'abc123', '111111', 'password1',
  'iloveyou', 'admin', 'welcome', 'monkey', 'dragon',
  'letmein', 'login', 'princess', 'solo', 'passw0rd',
  'master', 'hello', 'charlie', 'donald', 'password123',
  'football', 'shadow', 'superman', 'michael', '!@#$%^',
  '654321', '7777777', 'trustno1', 'jordan', 'harley',
  '123123', 'qwerty123', 'password2', 'sunshine', 'whatever',
];

/** Password patterns commonly used */
export const PASSWORD_PATTERNS: Array<{
  pattern: string;
  description: string;
  example: string;
  strength: 'very_weak' | 'weak' | 'fair';
}> = [
  { pattern: 'sequential', description: 'Sequential numbers or letters', example: '123456', strength: 'very_weak' },
  { pattern: 'keyboard', description: 'Keyboard patterns', example: 'qwerty', strength: 'very_weak' },
  { pattern: 'common_word', description: 'Common dictionary word', example: 'password', strength: 'very_weak' },
  { pattern: 'word_number', description: 'Word followed by number', example: 'password1', strength: 'weak' },
  { pattern: 'leetspeak', description: 'Letter substitutions', example: 'p@ssw0rd', strength: 'weak' },
  { pattern: 'reversed', description: 'Reversed common words', example: 'drowssap', strength: 'weak' },
  { pattern: 'double_word', description: 'Two words combined', example: 'passpass', strength: 'fair' },
  { pattern: 'word_special', description: 'Word with special char', example: 'pass!', strength: 'fair' },
];

// ============================================================================
// Technology Fingerprints
// ============================================================================

/** Web server fingerprints */
export const WEB_SERVER_FINGERPRINTS: Array<{
  serverHeader: string | RegExp;
  name: string;
  versionRegex?: RegExp;
  categories: string[];
}> = [
  { serverHeader: /apache/i, name: 'Apache', versionRegex: /apache\/?([\d.]+)/i, categories: ['web_server'] },
  { serverHeader: /nginx/i, name: 'Nginx', versionRegex: /nginx\/?([\d.]+)/i, categories: ['web_server'] },
  { serverHeader: /iis| microsoft-iis/i, name: 'IIS', versionRegex: /([\d.]+)/, categories: ['web_server'] },
  { serverHeader: /litespeed/i, name: 'LiteSpeed', categories: ['web_server'] },
  { serverHeader: /caddy/i, name: 'Caddy', categories: ['web_server'] },
  { serverHeader: /openresty/i, name: 'OpenResty', categories: ['web_server'] },
  { serverHeader: /cloudflare/i, name: 'Cloudflare', categories: ['cdn', 'proxy'] },
  { serverHeader: /vercel/i, name: 'Vercel', categories: ['hosting', 'cdn'] },
  { serverHeader: /netlify/i, name: 'Netlify', categories: ['hosting', 'cdn'] },
];

/** CMS fingerprints */
export const CMS_FINGERPRINTS: Array<{
  indicator: string;
  location: 'header' | 'meta' | 'cookie' | 'body';
  name: string;
  versionRegex?: RegExp;
}> = [
  { indicator: 'wp-content', location: 'body', name: 'WordPress' },
  { indicator: '/wp-json/', location: 'body', name: 'WordPress' },
  { indicator: 'wp-includes', location: 'body', name: 'WordPress' },
  { indicator: 'generator.*wordpress', location: 'meta', name: 'WordPress', versionRegex: /WordPress ([\d.]+)/i },
  { indicator: 'X-Drupal-Cache', location: 'header', name: 'Drupal' },
  { indicator: 'Drupal', location: 'meta', name: 'Drupal' },
  { indicator: '/sites/default/', location: 'body', name: 'Drupal' },
  { indicator: 'Joomla', location: 'meta', name: 'Joomla' },
  { indicator: '/media/jui/', location: 'body', name: 'Joomla' },
  { indicator: 'powered by magento', location: 'body', name: 'Magento' },
  { indicator: 'X-Magento-Cache-Debug', location: 'header', name: 'Magento' },
  { indicator: 'Shopify', location: 'header', name: 'Shopify' },
  { indicator: 'cdn.shopify.com', location: 'body', name: 'Shopify' },
];

/** Framework fingerprints */
export const FRAMEWORK_FINGERPRINTS: Array<{
  indicator: string;
  location: 'header' | 'meta' | 'cookie' | 'body';
  name: string;
}> = [
  { indicator: 'X-Powered-By: Express', location: 'header', name: 'Express.js' },
  { indicator: 'X-Powered-By: PHP', location: 'header', name: 'PHP' },
  { indicator: 'ASP.NET', location: 'header', name: 'ASP.NET' },
  { indicator: '__requestverificationtoken', location: 'body', name: 'ASP.NET MVC' },
  { indicator: '_csrf_token', location: 'cookie', name: 'Ruby on Rails' },
  { indicator: 'next.js', location: 'body', name: 'Next.js' },
  { indicator: '__next', location: 'cookie', name: 'Next.js' },
  { indicator: 'nuxt', location: 'body', name: 'Nuxt.js' },
  { indicator: 'angular', location: 'body', name: 'Angular' },
  { indicator: 'ng-version', location: 'body', name: 'Angular' },
  { indicator: 'vue', location: 'body', name: 'Vue.js' },
  { indicator: 'react', location: 'body', name: 'React' },
];

// ============================================================================
// IOC Patterns (Indicators of Compromise)
// ============================================================================

/** Malicious IP ranges and patterns */
export const MALICIOUS_IP_RANGES: string[] = [
  // Known botnet C2 IPs would go here in production
  // This is a placeholder structure
];

/** Suspicious domains/patterns */
export const SUSPICIOUS_DOMAIN_PATTERNS: RegExp[] = [
  /[a-z0-9]{20,}\.com$/i,  // Random-looking domains
  /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/,  // IP-based domains
  /-banking-/i,
  /-secure-/i,
  /-account-/i,
  /-verify-/i,
  /-update-/i,
  /paypal-.*\.com$/i,
  /apple-.*\.com$/i,
  /microsoft-.*\.com$/i,
];

/** Common malware hash prefixes (for lookup) */
export const KNOWN_MALWARE_HASHES: Record<string, string> = {
  // SHA256 hashes of known malware samples
  // This is a placeholder - real implementation would have actual hashes
};

// ============================================================================
// Port Information Database
// ============================================================================

/** Common ports and their associated services */
export const PORT_SERVICES: Record<number, {
  service: string;
  protocol: string;
  description: string;
  risk: 'low' | 'medium' | 'high' | 'critical';
}> = {
  21: { service: 'FTP', protocol: 'tcp', description: 'File Transfer Protocol', risk: 'high' },
  22: { service: 'SSH', protocol: 'tcp', description: 'Secure Shell', risk: 'low' },
  23: { service: 'Telnet', protocol: 'tcp', description: 'Telnet (unencrypted)', risk: 'critical' },
  25: { service: 'SMTP', protocol: 'tcp', description: 'Simple Mail Transfer', risk: 'medium' },
  53: { service: 'DNS', protocol: 'udp/tcp', description: 'Domain Name System', risk: 'medium' },
  80: { service: 'HTTP', protocol: 'tcp', description: 'Web Server (unencrypted)', risk: 'medium' },
  110: { service: 'POP3', protocol: 'tcp', description: 'Post Office Protocol v3', risk: 'high' },
  143: { service: 'IMAP', protocol: 'tcp', description: 'Internet Message Access', risk: 'medium' },
  443: { service: 'HTTPS', protocol: 'tcp', description: 'Web Server (encrypted)', risk: 'low' },
  445: { service: 'SMB', protocol: 'tcp', description: 'Server Message Block', risk: 'critical' },
  993: { service: 'IMAPS', protocol: 'tcp', description: 'IMAP over SSL/TLS', risk: 'low' },
  995: { service: 'POP3S', protocol: 'tcp', description: 'POP3 over SSL/TLS', risk: 'low' },
  1433: { service: 'MSSQL', protocol: 'tcp', description: 'Microsoft SQL Server', risk: 'high' },
  1521: { service: 'Oracle', protocol: 'tcp', description: 'Oracle Database', risk: 'high' },
  3306: { service: 'MySQL', protocol: 'tcp', description: 'MySQL/MariaDB', risk: 'high' },
  3389: { service: 'RDP', protocol: 'tcp', description: 'Remote Desktop Protocol', risk: 'critical' },
  5432: { service: 'PostgreSQL', protocol: 'tcp', description: 'PostgreSQL Database', risk: 'high' },
  5672: { service: 'RabbitMQ', protocol: 'tcp', description: 'RabbitMQ Message Broker', risk: 'medium' },
  6379: { service: 'Redis', protocol: 'tcp', description: 'Redis Key-Value Store', risk: 'high' },
  8080: { service: 'HTTP-Alt', protocol: 'tcp', description: 'HTTP Proxy/Web Console', risk: 'medium' },
  8443: { service: 'HTTPS-Alt', protocol: 'tcp', description: 'HTTPS Alternative', risk: 'medium' },
  8888: { service: 'HTTP-Alt', protocol: 'tcp', description: 'Common HTTP Alt Port', risk: 'medium' },
  9000: { service: 'SonarQube', protocol: 'tcp', description: 'SonarQube Code Analysis', risk: 'medium' },
  9090: { service: 'Prometheus', protocol: 'tcp', description: 'Prometheus Monitoring', risk: 'medium' },
  9200: { service: 'Elasticsearch', protocol: 'tcp', description: 'Elasticsearch Search Engine', risk: 'high' },
  27017: { service: 'MongoDB', protocol: 'tcp', description: 'MongoDB Database', risk: 'high' },
};

/** Ports to scan by default */
export const DEFAULT_SCAN_PORTS: number[] = [
  21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
  993, 995, 1433, 1521, 3306, 3389, 5432, 5672,
  6379, 8080, 8443, 8888, 9000, 9090, 9200, 27017,
];
