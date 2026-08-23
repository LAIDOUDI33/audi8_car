/**
 * OSINT Framework Type Definitions
 * Comprehensive type system for all OSINT modules
 */

// ============================================================================
// Core Response Types
// ============================================================================

/** Standard API response wrapper */
export interface APIResponse<T = unknown> {
  success: boolean;
  data: T;
  metadata: ResponseMetadata;
}

/** Response metadata */
export interface ResponseMetadata {
  tool: string;
  timestamp: string;
  executionTimeMs: number;
  sourcesQueried: number;
  requestId?: string;
  rateLimitRemaining?: number;
}

/** Standard finding format across all modules */
export interface Finding {
  id: string;
  type: FindingType;
  source: string;
  confidence: ConfidenceLevel;
  data: Record<string, unknown>;
  riskIndicator: boolean;
  sensitive: boolean;
  timestamp?: string;
}

/** Types of findings */
export type FindingType = 
  | 'dns_record'
  | 'social_profile'
  | 'breach'
  | 'leak'
  | 'metadata'
  | 'ip_intelligence'
  | 'asn_info'
  | 'certificate'
  | 'subdomain'
  | 'technology'
  | 'archive_snapshot'
  | 'whois_record'
  | 'email_validation'
  | 'username_match'
  | 'network_service'
  | 'document_analysis';

/** Confidence levels for findings */
export type ConfidenceLevel = 'high' | 'medium' | 'low';

/** Risk score (0-10) */
export interface RiskAssessment {
  riskScore: number; // 0-10
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  summary: string;
  indicators: string[];
  recommendations: string[];
}

/** Target data with findings and risk assessment */
export interface TargetData {
  target: string;
  findings: Finding[];
  riskScore: number;
  summary: string;
}

// ============================================================================
// Email OSINT Types
// ============================================================================

/** Email validation request */
export interface EmailValidationRequest {
  email: string;
  checkMX?: boolean;
  checkSMTP?: boolean;
  checkDisposable?: boolean;
  checkRoleBased?: boolean;
}

/** Email validation result */
export interface EmailValidationResult {
  email: string;
  isValid: boolean;
  isValidFormat: boolean;
  domain: string;
  localPart: string;
  isDisposable: boolean;
  isRoleBased: boolean;
  mxRecords: MXRecord[];
  smtpCheck: SMTPCheckResult;
  suggestions?: string[];
  riskIndicators: string[];
}

/** MX record */
export interface MXRecord {
  domain: string;
  priority: number;
  ttl: number;
}

/** SMTP verification result */
export interface SMTPCheckResult {
  checked: boolean;
  valid: boolean;
  catchAll: boolean;
  fullInbox: boolean;
  error?: string;
}

/** Breach check request */
export interface BreachCheckRequest {
  email: string;
  includeSensitive?: boolean;
  includeRetired?: boolean;
}

/** Breach check result */
export interface BreachCheckResult {
  email: string;
  breached: boolean;
  breachCount: number;
  breaches: BreachDetail[];
  passwordStrength?: PasswordStrengthAnalysis;
  recommendations: string[];
  firstBreachDate?: string;
  lastBreachDate?: string;
}

/** Individual breach detail */
export interface BreachDetail {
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
  logoUrl?: string;
}

/** Password strength analysis */
export interface PasswordStrengthAnalysis {
  password: string;
  strength: 'very_weak' | 'weak' | 'fair' | 'strong' | 'very_strong';
  score: number; // 0-100
  crackTimeSeconds: number;
  crackTimeDisplay: string;
  length: number;
  characterSets: number;
  patterns: string[];
  suggestions: string[];
  isInCommonList: boolean;
}

/** Email enumeration request */
export interface EmailEnumerationRequest {
  domain: string;
  firstName?: string;
  lastName?: string;
  patterns?: EmailPattern[];
  depth?: 'basic' | 'standard' | 'comprehensive';
  limit?: number;
}

/** Email pattern types */
export type EmailPattern = 
  | 'first.last'
  | 'firstlast'
  | 'flast'
  | 'firstl'
  | 'first.last1'
  | 'f.last'
  | 'last.first'
  | 'lastf'
  | '_firstlast_'
  | 'first_'
  | '-firstlast-';

/** Email enumeration result */
export interface EmailEnumerationResult {
  domain: string;
  emails: EnumeratedEmail[];
  totalFound: number;
  patternsUsed: EmailPattern[];
  validDomains: string[];
}

/** Enumerated email entry */
export interface EnumeratedEmail {
  email: string;
  pattern: EmailPattern;
  confidence: ConfidenceLevel;
  validated: boolean;
  source?: string;
}

/** Social profile search by email request */
export interface SocialProfileByEmailRequest {
  email: string;
  platforms?: string[];
  deepSearch?: boolean;
}

/** Social profile result */
export interface SocialProfileResult {
  platform: string;
  username?: string;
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
  matchedBy: 'email' | 'username';
  confidence: ConfidenceLevel;
}

/** Domain extraction from email */
export interface DomainExtractionResult {
  domain: string;
  whoisInfo?: Partial<WHOISResult>;
  dnsRecords?: Partial<DNSReconnaissanceResult>;
  securityPosture?: SecurityPosture;
}

// ============================================================================
// Domain OSINT Types
// ============================================================================

/** DNS reconnaissance request */
export interface DNSReconRequest {
  domain: string;
  recordTypes?: DNSRecordType[];
  checkSecurity?: boolean;
  resolveSubdomains?: boolean;
}

/** DNS record types */
export type DNSRecordType = 'A' | 'AAAA' | 'MX' | 'NS' | 'TXT' | 'CNAME' | 'SOA' | 'SRV' | 'CAA' | 'PTR';

/** DNS record structure */
export interface DNSRecord {
  type: DNSRecordType;
  value: string;
  ttl?: number;
  priority?: number;
  class?: string;
}

/** Full DNS reconnaissance result */
export interface DNSReconnaissanceResult {
  domain: string;
  records: Record<DNSRecordType, DNSRecord[]>;
  securityAnalysis: SecurityAnalysis;
  nameservers: string[];
  mailServers: string[];
  totalRecords: number;
}

/** Security analysis for DNS */
export interface SecurityAnalysis {
  spfConfigured: boolean;
  spfRecord?: SPFRecord;
  dmarcConfigured: boolean;
  dmarcRecord?: DMARCRecord;
  dkimConfigured: boolean;
  dkimRecords?: DKIMRecord[];
  dnssecEnabled: boolean;
  dnssecStatus?: string;
  securityScore: number; // 0-10
  issues: SecurityIssue[];
  recommendations: string[];
}

/** SPF record details */
export interface SPFRecord {
  record: string;
  version: string;
  mechanisms: SPFMechanism[];
  allPolicy: '-' | '~' | '?' | '+';
  includes: string[];
  ip4Ranges: string[];
  ip6Ranges: string[];
  domains: string[];
  lookupLimit: number;
  isValid: boolean;
  warnings: string[];
}

/** SPF mechanism */
export interface SPFMechanism {
  qualifier: string;
  value: string;
  type: 'all' | 'include' | 'a' | 'mx' | 'ptr' | 'ip4' | 'ip6' | 'exists' | 'redirect' | 'exp';
}

/** DMARC record details */
export interface DMARCRecord {
  record: string;
  version: string;
  policy: DMARCPolicy;
  subdomainPolicy?: DMARCPolicy;
  percentage: number;
  ruf?: string[];
  rua?: string[];
  adkim: 'r' | 's';
  aspf: 'r' | 's';
  fo: string[];
  pct: number;
  reportInterval?: number;
  isValid: boolean;
  warnings: string[];
}

/** DMARC policy values */
export type DMARCPolicy = 'none' | 'quarantine' | 'reject';

/** DKIM record details */
export interface DKIMRecord {
  selector: string;
  record: string;
  version: string;
  hashingAlgorithm: string;
  keyType: string;
  publicKey: string;
  notes: string[];
  service: string[];
  isValid: boolean;
}

/** Security issue found */
export interface SecurityIssue {
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  description: string;
  recommendation: string;
}

/** Subdomain enumeration request */
export interface SubdomainEnumerationRequest {
  domain: string;
  wordlist?: string[];
  usePermutations?: boolean;
  useCommonSubdomains?: boolean;
  resolveIPs?: boolean;
  checkHTTP?: boolean;
  limit?: number;
}

/** Subdomain result */
export interface SubdomainResult {
  subdomain: string;
  fqdn: string;
  ipAddresses: string[];
  technologies?: string[];
  status: 'active' | 'redirect' | 'error' | 'unknown';
  httpStatus?: number;
  cnameChain?: string[];
  title?: string;
  source: 'wordlist' | 'permutation' | 'certificate' | 'dns' | 'search_engine';
}

/** WHOIS lookup request */
export interface WHOISLookupRequest {
  domain: string;
  includeRaw?: boolean;
  server?: string;
}

/** WHOIS result */
export interface WHOISResult {
  domain: string;
  registrar: string;
  registrarUrl?: string;
  registrantOrganization?: string;
  registrantName?: string;
  registrantCountry?: string;
  registrantState?: string;
  registrantCity?: string;
  registrantEmail?: string;
  registrantPhone?: string;
  adminEmail?: string;
  adminName?: string;
  techEmail?: string;
  techName?: string;
  billingEmail?: string;
  creationDate?: string;
  expirationDate?: string;
  updatedDate?: string;
  nameServers: string[];
  dnssec?: boolean;
  status: string[];
  rawWhois?: string;
  ageDays?: number;
  daysUntilExpiry?: number;
}

/** SSL certificate info request */
export interface SSLCertificateRequest {
  domain: string;
  port?: number;
  checkTransparency?: boolean;
}

/** SSL certificate information */
export interface SSLCertificateInfo {
  domain: string;
  certificate: CertificateDetails;
  chain: CertificateDetails[];
  transparencyLogs?: TransparencyLogEntry[];
  securityIssues: SecurityIssue[];
  grade: string; // A+ to F
}

/** Certificate details */
export interface CertificateDetails {
  subject: CertificateSubject;
  issuer: CertificateSubject;
  serialNumber: string;
  notBefore: string;
  notAfter: string;
  daysUntilExpiry: number;
  isExpired: boolean;
  isValid: boolean;
  signatureAlgorithm: string;
  publicKeyAlgorithm: string;
  publicKeySize: number;
  fingerprint: CertificateFingerprint;
  sanEntries: SANEntry[];
  version: number;
  extensions: CertificateExtension[];
}

/** Certificate subject/issuer info */
export interface CertificateSubject {
  commonName: string;
  organization?: string;
  organizationalUnit?: string;
  country?: string;
  state?: string;
  locality?: string;
  email?: string;
}

/** Certificate fingerprint */
export interface CertificateFingerprint {
  sha256: string;
  sha1: string;
  md5: string;
}

/** Subject Alternative Name entry */
export interface SANEntry {
  type: 'DNS' | 'IP' | 'email' | 'URI' | 'other';
  value: string;
}

/** Certificate extension */
export interface CertificateExtension {
  name: string;
  value: boolean | string | string[];
  critical: boolean;
}

/** Certificate transparency log entry */
export interface TransparencyLogEntry {
  logId: string;
  logName: string;
  index: number;
  timestamp: string;
  issuer: CertificateSubject;
}

/** Technology stack detection request */
export interface TechStackDetectionRequest {
  url: string;
  headersOnly?: boolean;
  deepScan?: boolean;
}

/** Technology detection result */
export interface TechStackDetectionResult {
  url: string;
  technologies: DetectedTechnology[];
  categories: TechnologyCategorySummary[];
  metaTags: Record<string, string>;
  headers: Record<string, string>;
  serverFingerprint: ServerFingerprint;
  confidence: number;
}

/** Detected technology */
export interface DetectedTechnology {
  name: string;
  category: TechCategory;
  version?: string;
  icon?: string;
  website?: string;
  confidence: number;
  technique: string;
}

/** Technology categories */
export type TechCategory = 
  | 'web_server'
  | 'programming_language'
  | 'cms'
  | 'framework'
  | 'cdn'
  | 'analytics'
  | 'database'
  | 'operating_system'
  | 'web_framework'
  | 'javascript_library'
  | 'marketing'
  | 'security'
  | 'other';

/** Category summary */
export interface TechnologyCategorySummary {
  category: TechCategory;
  count: number;
  technologies: string[];
}

/** Server fingerprint */
export interface ServerFingerprint {
  serverHeader?: string;
  poweredBy?: string;
  xPoweredBy?: string;
  xGenerator?: string;
  via?: string;
  serverVersion?: string;
  technologies: string[];
}

/** Web archive check request */
export interface WebArchiveRequest {
  domain: string;
  startDate?: string;
  endDate?: string;
  limit?: number;
}

/** Web archive snapshot */
export interface ArchiveSnapshot {
  url: string;
  timestamp: string;
  status: string;
  archivedUrl: string;
  size?: number;
  mimeType?: string;
  title?: string;
  statusCode: number;
}

/** Web archive result */
export interface WebArchiveResult {
  domain: string;
  snapshots: ArchiveSnapshot[];
  totalSnapshots: number;
  firstSnapshot?: string;
  lastSnapshot?: string;
  yearsAvailable: number[];
}

/** IP history for domain */
export interface IPHistoryEntry {
  ip: string;
  firstSeen: string;
  lastSeen: string;
  asn?: string;
  country?: string;
  hostingProvider?: string;
}

/** Security posture assessment */
export interface SecurityPosture {
  overallScore: number; // 0-100
  grade: string; // A-F
  categories: {
    dnsSecurity: ScoreDetail;
    sslTLS: ScoreDetail;
    emailSecurity: ScoreDetail;
    webSecurity: ScoreDetail;
    reputation: ScoreDetail;
  };
  criticalIssues: SecurityIssue[];
  recommendations: string[];
}

/** Score detail */
export interface ScoreDetail {
  score: number;
  maxScore: number;
  status: 'pass' | 'warn' | 'fail' | 'info';
  findings: string[];
}

// ============================================================================
// Social Media OSINT Types
// ============================================================================

/** Username search request */
export interface UsernameSearchRequest {
  username: string;
  platforms?: string[];
  includeInactive?: boolean;
  deepSearch?: boolean;
}

/** Username search result */
export interface UsernameSearchResult {
  username: string;
  results: PlatformSearchResult[];
  totalFound: number;
  activeProfiles: number;
  inactiveProfiles: number;
  uniqueAvatars: number;
  bioConsistency: BioConsistency;
}

/** Platform search result */
export interface PlatformSearchResult {
  platform: string;
  url: string;
  username: string;
  found: boolean;
  isActive: boolean;
  displayName?: string;
  bio?: string;
  avatarUrl?: string;
  followersCount?: number;
  followingCount?: number;
  postsCount?: number;
  joinedDate?: string;
  lastActivity?: string;
  verified: boolean;
  linkToProfile?: string;
  confidence: ConfidenceLevel;
}

/** Bio consistency analysis */
export interface BioConsistency {
  consistent: boolean;
  commonElements: string[];
  variations: string[];
  similarityScore: number; // 0-100
}

/** Profile analysis request */
export interface ProfileAnalysisRequest {
  platform: string;
  username: string;
  includePosts?: boolean;
  postLimit?: number;
  analyzeConnections?: boolean;
}

/** Profile analysis result */
export interface ProfileAnalysisResult {
  platform: string;
  username: string;
  profile: DetailedProfile;
  posts?: SocialPost[];
  analysis: ProfileAnalysis;
  connections?: ConnectionAnalysis;
}

/** Detailed profile information */
export interface DetailedProfile {
  displayName: string;
  bio: string;
  avatarUrl: string;
  bannerUrl?: string;
  location?: string;
  website?: string;
  joinDate: string;
  followersCount: number;
  followingCount: number;
  postsCount: number;
  verified: boolean;
  isPrivate: boolean;
  isBusiness: boolean;
  additionalInfo: Record<string, unknown>;
}

/** Social post/timeline item */
export interface SocialPost {
  id: string;
  platform: string;
  author: string;
  content: string;
  timestamp: string;
  likes?: number;
  shares?: number;
  comments?: number;
  views?: number;
  url?: string;
  mediaUrls?: string[];
  hashtags?: string[];
  mentions?: string[];
  sentiment: SentimentType;
  language?: string;
}

/** Sentiment types */
export type SentimentType = 'positive' | 'negative' | 'neutral' | 'mixed';

/** Profile analysis metrics */
export interface ProfileAnalysis {
  activityLevel: 'very_active' | 'active' | 'moderate' | 'inactive' | 'dormant';
  postingFrequency: PostingFrequency;
  contentCategories: ContentCategory[];
  sentimentDistribution: SentimentDistribution;
  peakActivityHours: number[];
  estimatedReach: number;
  influenceScore: number; // 0-100
  redFlags: RedFlag[];
}

/** Posting frequency */
export interface PostingFrequency {
  averagePostsPerDay: number;
  averagePostsPerWeek: number;
  averagePostsPerMonth: number;
  mostActiveDay: string;
  lastPostDate?: string;
  longestGapDays?: number;
}

/** Content category */
export interface ContentCategory {
  category: string;
  percentage: number;
  keywords: string[];
}

/** Sentiment distribution */
export interface SentimentDistribution {
  positive: number;
  negative: number;
  neutral: number;
  mixed: number;
  dominant: SentimentType;
}

/** Red flag indicators */
export interface RedFlag {
  type: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  description: string;
  evidence?: string;
}

/** Social graph mapping request */
export interface SocialGraphRequest {
  target: string;
  platform: string;
  depth?: number;
  includeFollowers?: boolean;
  includeFollowing?: boolean;
  maxConnections?: number;
}

/** Social graph result */
export interface SocialGraphResult {
  target: string;
  platform: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  statistics: GraphStatistics;
  clusters: Cluster[];
  influentialUsers: InfluentialUser[];
}

/** Graph node (user/account) */
export interface GraphNode {
  id: string;
  label: string;
  type: 'target' | 'connection' | 'mutual' | 'influencer';
  metadata: NodeMetadata;
}

/** Node metadata */
export interface NodeMetadata {
  username: string;
  displayName?: string;
  avatarUrl?: string;
  followersCount?: number;
  followingCount?: number;
  verified?: boolean;
  bio?: string;
  connectionType?: string;
}

/** Graph edge (relationship) */
export interface GraphEdge {
  source: string;
  target: string;
  relationship: RelationshipType;
  weight: number;
  since?: string;
}

/** Relationship types */
export type RelationshipType = 
  | 'following'
  | 'follower'
  | 'mutual'
  | 'mentioned'
  | 'likes'
  | 'reposted'
  | 'tagged'
  | 'connected';

/** Graph statistics */
export interface GraphStatistics {
  totalNodes: number;
  totalEdges: number;
  density: number;
  avgConnections: number;
  maxDepth: number;
  clusteringCoefficient: number;
}

/** Cluster of connected users */
export interface Cluster {
  id: string;
  size: number;
  members: string[];
  commonInterests?: string[];
  centralityScore: number;
}

/** Influential user in network */
export interface InfluentialUser {
  userId: string;
  username: string;
  centralityScore: number;
  betweennessCentrality: number;
  eigenvectorCentrality: number;
  influenceTier: 'top' | 'high' | 'medium' | 'low';
}

/** Connection analysis */
export interface ConnectionAnalysis {
  totalFollowers: number;
  totalFollowing: number;
  mutualConnections: number;
  topConnections: TopConnection[];
  connectionGrowth: ConnectionGrowth;
}

/** Top connection */
export interface TopConnection {
  username: string;
  displayName?: string;
  relationship: RelationshipType;
  interactionCount: number;
  lastInteraction?: string;
}

/** Connection growth over time */
export interface ConnectionGrowth {
  currentPeriod: GrowthPeriod;
  previousPeriod: GrowthPeriod;
  growthRate: number;
  trend: 'increasing' | 'stable' | 'decreasing';
}

/** Growth period stats */
export interface GrowthPeriod {
  newFollowers: number;
  unfollowers: number;
  netChange: number;
  startDate: string;
  endDate: string;
}

/** Image metadata extraction request */
export interface ImageMetadataRequest {
  imageUrl?: string;
  imageBase64?: string;
  extractGPS?: boolean;
  extractEXIF?: boolean;
  extractThumbnail?: boolean;
}

/** Image metadata result */
export interface ImageMetadataResult {
  fileName: string;
  fileType: string;
  fileSize: number;
  exifData?: EXIFData;
  gpsData?: GPSData;
  thumbnailData?: ThumbnailData;
  hasLocationData: boolean;
  hasCameraData: boolean;
  privacyRisks: PrivacyRisk[];
  riskScore: number;
}

/** EXIF data from image */
export interface EXIFData {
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
  software?: string;
  dateTimeOriginal?: string;
  dateTimeDigitized?: string;
  allTags: Record<string, unknown>;
}

/** GPS data from image */
export interface GPSData {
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

/** Thumbnail data */
export interface ThumbnailData {
  present: boolean;
  format?: string;
  width?: number;
  height?: number;
  size?: number;
  base64?: string;
}

/** Privacy risk indicator */
export interface PrivacyRisk {
  type: 'location' | 'device_info' | 'timestamp' | 'software' | 'other';
  severity: 'low' | 'medium' | 'high' | 'critical';
  description: string;
  recommendation: string;
}

// ============================================================================
// Network OSINT Types
// ============================================================================

/** IP intelligence request */
export interface IPIntelligenceRequest {
  ip: string;
  checkBlacklists?: boolean;
  checkPorts?: boolean;
  portsToCheck?: number[];
  includeHistory?: boolean;
}

/** IP intelligence result */
export interface IPIntelligenceResult {
  ip: string;
  geolocation: GeolocationData;
  networkInfo: NetworkInfo;
  threatIntel: ThreatIntelligence;
  reputation: ReputationData;
  services?: ServiceInfo[];
  history?: IPHistoryEntry[];
  riskScore: number;
  summary: string;
}

/** Geolocation data */
export interface GeolocationData {
  country: string;
  countryCode: string;
  region: string;
  regionCode: string;
  city: string;
  postalCode?: string;
  latitude: number;
  longitude: number;
  timezone: string;
  accuracyRadius: number;
  continent: string;
  continentCode: string;
  localeCodes: string[];
}

/** Network information */
export interface NetworkInfo {
  isp: string;
  org: string;
  asn: string;
  asnName: string;
  asnType: string;
  netblock: string;
  cidr: string;
  prefixLength: number;
  gateway?: string;
  isProxy: boolean;
  isVPN: boolean;
  isTor: boolean
  isRelay: boolean;
  isHosting: boolean;
  isMobile: boolean;
  connectionType: string;
}

/** Threat intelligence */
export interface ThreatIntelligence {
  isTorExit: boolean;
  isKnownAttacker: boolean;
  isKnownAbuser: boolean;
  threatLevel: ThreatLevel;
  threats: ThreatIndicator[];
  lastReported?: string;
  reportsCount: number;
}

/** Threat level */
export type ThreatLevel = 'low' | 'medium' | 'high' | 'critical';

/** Threat indicator */
export interface ThreatIndicator {
  source: string;
  type: string;
  severity: ThreatLevel;
  description: string;
  firstSeen: string;
  lastSeen: string;
  reference?: string;
}

/** Reputation data */
export interface ReputationData {
  score: number; // 0-100
  category: ReputationCategory;
  blacklistCount: number;
  blacklists: BlacklistEntry[];
  abuseConfidence: number;
  lastReport?: string;
  reports: number;
}

/** Reputation category */
export type ReputationCategory = 'clean' | 'suspicious' | 'malicious' | 'unknown';

/** Blacklist entry */
export interface BlacklistEntry {
  name: string;
  listed: boolean;
  reason?: string;
  lastSeen?: string;
  removalUrl?: string;
}

/** Service/port information */
export interface ServiceInfo {
  port: number;
  protocol: string;
  state: 'open' | 'closed' | 'filtered';
  service?: string;
  version?: string;
  banner?: string;
  cpe?: string;
  risk: 'low' | 'medium' | 'high' | 'critical';
}

/** ASN information request */
export interface ASNLookupRequest {
  asn?: string;
  ip?: string;
  includePeers?: boolean;
  includeNetblocks?: boolean;
}

/** ASN lookup result */
export interface ASNLookupResult {
  asn: string;
  name: string;
  description: string;
  country: string;
  allocated: string;
  registry: string;
  type: string;
  netblocks: Netblock[];
  peers: PeerInfo[];
  upstreams: PeerInfo[];
  downstreams: PeerInfo[];
  totalIps: number;
  totalPrefixes: number;
  lookingGlassUrls: string[];
  contactEmails: string[];
  abuseContact?: string;
}

/** Netblock/CIDR range */
export interface Netblock {
  cidr: string;
  size: number;
  type: 'ipv4' | 'ipv6';
  country?: string;
  description?: string;
  allocated?: string;
}

/** Peer AS information */
export interface PeerInfo {
  asn: string;
  name: string;
  country?: string;
  relationship: 'peer' | 'upstream' | 'downstream' | 'unknown';
}

/** CIDR expansion request */
export interface CIDRExpansionRequest {
  ip: string;
  cidr?: string;
  includeHosts?: boolean;
  maxHosts?: number;
}

/** CIDR expansion result */
export interface CIDRExpansionResult {
  inputIp: string;
  networkAddress: string;
  broadcastAddress: string;
  netmask: string;
  cidr: string;
  prefixLength: number;
  totalHosts: number;
  usableHosts: number;
  hostRange: { start: string; end: string };
  hosts?: HostInfo[];
  wildcardMask: string;
  ipClass: string;
  isPrivate: boolean;
  isReserved: boolean;
  isMulticast: boolean;
}

/** Individual host in CIDR range */
export interface HostInfo {
  ip: string;
  hostname?: string;
  reverseDns?: string;
  status?: 'responsive' | 'unresponsive' | 'unknown';
  openPorts?: number[];
}

/** Reverse DNS lookup request */
export interface ReverseDNSRequest {
  ip: string;
}

/** Reverse DNS result */
export interface ReverseDNSResult {
  ip: string;
  hostnames: HostnameEntry[];
  primaryHostname?: string;
  ptrRecords: PTRRecord[];
}

/** Hostname entry */
export interface HostnameEntry {
  hostname: string;
  type: 'PTR' | 'CNAME';
  ttl: number;
}

/** PTR record */
export interface PTRRecord {
  hostname: string;
  resolvedIp: string;
  ttl: number;
  authoritative: boolean;
}

// ============================================================================
// Document & Data OSINT Types
// ============================================================================

/** Document metadata extraction request */
export interface DocumentMetadataRequest {
  documentUrl?: string;
  documentBase64?: string;
  extractText?: boolean;
  analyzePII?: boolean;
  detectLanguage?: boolean;
}

/** Document metadata result */
export interface DocumentMetadataResult {
  fileName: string;
  fileType: string;
  fileSize: number;
  mimeType: string;
  exifData?: EXIFData;
  gpsData?: GPSData;
  author?: string;
  creationDate?: string;
  modificationDate?: string;
  lastModifiedBy?: string;
  software?: string;
  title?: string;
  subject?: string;
  keywords?: string[];
  creator?: string;
  producer?: string;
  pageCount?: number;
  wordCount?: number;
  charCount?: number;
  hasHiddenData: boolean;
  hiddenDataTypes: string[];
  extractedText?: string;
  entities: EntityExtraction[];
  piiDetected: PIIDetection[];
  sensitivePatterns: SensitivePattern[];
  language?: string;
  readabilityScore: number;
  classification: ClassificationLevel;
  riskScore: number;
  recommendations: string[];
}

/** Classification levels */
export type ClassificationLevel = 'public' | 'internal' | 'confidential' | 'restricted' | 'top_secret';

/** Entity extraction */
export interface EntityExtraction {
  type: EntityType;
  value: string;
  confidence: number;
  context: string;
  position: { start: number; end: number };
}

/** Entity types */
export type EntityType = 
  | 'person'
  | 'organization'
  | 'location'
  | 'email'
  | 'phone'
  | 'url'
  | 'date'
  | 'money'
  | 'ip_address'
  | 'hash'
  | 'credit_card'
  | 'ssn'
  | 'passport'
  | 'driver_license';

/** PII detection */
export interface PIIDetection {
  type: PIICategory;
  value: string;
  maskedValue: string;
  riskLevel: RiskLevel;
  position: { start: number; end: number };
  context?: string;
}

/** PII categories */
export type PIICategory = 
  | 'ssn'
  | 'credit_card'
  | 'bank_account'
  | 'passport'
  | 'driver_license'
  | 'email'
  | 'phone'
  | 'address'
  | 'medical_id'
  | 'tax_id';

/** Risk levels */
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

/** Sensitive pattern match */
export interface SensitivePattern {
  pattern: string;
  type: PatternType;
  value: string;
  riskLevel: RiskLevel;
  position: { start: number; end: number };
  context?: string;
}

/** Sensitive pattern types */
export type PatternType = 
  | 'api_key'
  | 'password'
  | 'token'
  | 'credential'
  | 'private_key'
  | 'secret'
  | 'aws_key'
  | 'github_token'
  | 'jwt'
  | 'database_url';

/** Username/naming pattern analysis request */
export interface NamingPatternRequest {
  domain: string;
  knownEmails?: string[];
  sampleSize?: number;
  deepAnalysis?: boolean;
}

/** Naming pattern analysis result */
export interface NamingPatternResult {
  domain: string;
  detectedPatterns: DetectedPattern[];
  formatExamples: FormatExample[];
  statistics: PatternStatistics;
  recommendations: string[];
  confidence: number;
}

/** Detected naming pattern */
export interface DetectedPattern {
  pattern: EmailPattern;
  frequency: number;
  percentage: number;
  examples: string[];
  confidence: ConfidenceLevel;
}

/** Format example */
export interface FormatExample {
  firstName: string;
  lastName: string;
  generatedEmail: string;
  actualEmail?: string;
  matches: boolean;
}

/** Pattern statistics */
export interface PatternStatistics {
  totalAnalyzed: number;
  uniquePatterns: number;
  dominantPattern: EmailPattern;
  consistencyScore: number; // 0-100
  hasMultipleFormats: boolean;
  usesNumbers: boolean;
  usesSeparators: boolean;
}

/** Data leak search request */
export interface DataLeakSearchRequest {
  query: string;
  queryType: 'email' | 'username' | 'domain' | 'keyword' | 'hash';
  sources?: LeakSource[];
  dateRange?: { start: string; end: string };
  includePastes?: boolean;
  includeDarkWeb?: boolean;
}

/** Data leak sources */
export type LeakSource = 
  | 'pastebin'
  | 'github'
  | 'gitlab'
  | 'dark_web'
  | 'telegram'
  | 'discord'
  | 'forums'
  | 'breach_database';

/** Data leak search result */
export interface DataLeakSearchResult {
  query: string;
  queryType: string;
  found: boolean;
  totalResults: number;
  leaks: LeakEntry[];
  sourcesQueried: string[];
  riskAssessment: RiskAssessment;
  recommendations: string[];
}

/** Individual leak entry */
export interface LeakEntry {
  id: string;
  title: string;
  source: LeakSource;
  sourceUrl?: string;
  leakedDate: string;
  discoveredDate: string;
  dataClasses: string[];
  preview: string;
  size?: number;
  recordsCount?: number;
  verified: boolean;
  sensitivity: SensitivityLevel;
  tags: string[];
}

/** Sensitivity level */
export type SensitivityLevel = 'public' | 'internal' | 'confidential' | 'restricted';

/** Dark web monitoring request */
export interface DarkWebMonitorRequest {
  query: string;
  queryType: 'email' | 'username' | 'domain' | 'credit_card' | 'keyword';
  monitorType: 'search' | 'monitor' | 'alert';
  timeframe?: string;
}

/** Dark web monitoring result */
export interface DarkWebMonitorResult {
  query: string;
  mentions: DarkWebMention[];
  totalMentions: number;
  riskLevel: ThreatLevel;
  trendingKeywords: TrendingKeyword[];
  marketplaceListings?: MarketplaceListing[];
  alertSettings?: AlertConfig;
}

/** Dark web mention */
export interface DarkWebMention {
  id: string;
  source: string;
  sourceType: 'marketplace' | 'forum' | 'chat' | 'paste_site' | 'other';
  title: string;
  content: string;
  datePosted: string;
  discoveredDate: string;
  relevanceScore: number;
  credibility: CredibilityLevel;
  threatType: ThreatType;
  associatedActors?: string[];
  iocExtracted: IOC[];
}

/** Credibility level */
export type CredibilityLevel = 'verified' | 'likely' | 'unverified' | 'questionable';

/** Threat type */
export type ThreatType = 
  | 'data_sale'
  | 'credential_leak'
  | 'vulnerability_disclosure'
  | 'tool_sharing'
  | 'tutorial'
  | 'discussion'
  | 'marketplace_listing'
  | 'extortion'
  | 'other';

/** Indicators of compromise */
export interface IOC {
  type: 'ip' | 'domain' | 'url' | 'email' | 'hash' | 'bitcoin_address' | 'other';
  value: string;
  confidence: number;
  context: string;
}

/** Trending keyword */
export interface TrendingKeyword {
  keyword: string;
  mentions: number;
  trend: 'rising' | 'falling' | 'stable';
  relatedTerms: string[];
}

/** Marketplace listing */
export interface MarketplaceListing {
  id: string;
  marketplace: string;
  title: description: string;
  price: number;
  currency: string;
  dataType: string;
  recordsCount: number;
  seller: SellerInfo;
  postedDate: string;
  verified: boolean;
  rating?: number;
}

/** Seller information */
export interface SellerInfo {
  username: string;
  rating: number;
  totalSales: number;
  memberSince: string;
  trustLevel: string;
}

/** Alert configuration */
export interface AlertConfig {
  enabled: boolean;
  frequency: 'realtime' | 'hourly' | 'daily' | 'weekly';
  channels: ('email' | 'webhook' | 'slack' | 'discord')[];
  keywords: string[];
  threshold: number;
}

// ============================================================================
// Bulk Operations Types
// ============================================================================

/** Bulk reconnaissance request */
export interface BulkReconRequest {
  target: string;
  targetType: 'email' | 'domain' | 'ip' | 'username' | 'url';
  modules: OSINTModule[];
  options?: ReconOptions;
  callbackUrl?: string;
}

/** Available OSINT modules */
export type OSINTModule = 
  | 'email_validation'
  | 'breach_check'
  | 'email_enumeration'
  | 'social_profiles'
  | 'dns_reconnaissance'
  | 'subdomain_enumeration'
  | 'whois_lookup'
  | 'ssl_certificate'
  | 'tech_stack_detection'
  | 'web_archive'
  | 'username_search'
  | 'profile_analysis'
  | 'social_graph'
  | 'ip_intelligence'
  | 'asn_lookup'
  | 'cidr_expansion'
  | 'document_metadata'
  | 'naming_patterns'
  | 'data_leak_search'
  | 'dark_web_monitor';

/** Reconnaissance options */
export interface ReconOptions {
  timeout?: number;
  maxConcurrentRequests?: number;
  cacheResults?: boolean;
  includeSimulatedData?: boolean;
  riskThreshold?: number;
}

/** Bulk reconnaissance result */
export interface BulkReconResult {
  target: string;
  targetType: string;
  startTime: string;
  endTime: string;
  executionTimeMs: number;
  modulesCompleted: ModuleResult[];
  overallRiskScore: number;
  overallRiskLevel: string;
  summary: string;
  findings: Finding[];
  recommendations: string[];
  artifacts: Artifact[];
}

/** Individual module result */
export interface ModuleResult {
  module: OSINTModule;
  status: 'completed' | 'failed' | 'skipped' | 'timeout';
  executionTimeMs: number;
  findingCount: number;
  error?: string;
  data?: unknown;
}

/** Generated artifact */
export interface Artifact {
  type: 'report' | 'graph' | 'timeline' | 'ioc_list' | 'other';
  name: string;
  content: string;
  format: string;
  size: number;
}

// ============================================================================
// Health Check Types
// ============================================================================

/** Health check response */
export interface HealthCheckResponse {
  status: 'healthy' | 'degraded' | 'unhealthy';
  uptime: number;
  version: string;
  timestamp: string;
  services: ServiceHealth[];
  rateLimits: RateLimitStatus;
  cacheStats: CacheStats;
}

/** Individual service health */
export interface ServiceHealth {
  name: string;
  status: 'up' | 'down' | 'degraded';
  latencyMs: number;
  lastChecked: string;
  error?: string;
}

/** Rate limit status */
export interface RateLimitStatus {
  enabled: boolean;
  requestsPerMinute: number;
  currentUsage: number;
  resetTime: string;
}

/** Cache statistics */
export interface CacheStats {
  enabled: boolean;
  size: number;
  maxSize: number;
  hitRate: number;
  entries: number;
}
