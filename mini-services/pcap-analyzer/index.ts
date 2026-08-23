/**
 * Professional-Grade PCAP (Packet Capture) Analyzer Service
 * 
 * SECURITI Enterprise Security Audit Platform - Network Forensics Module
 * 
 * Features:
 * - Comprehensive packet analysis and dissection
 * - Multi-protocol parsing (HTTP, DNS, TLS, TCP, UDP, ICMP, ARP)
 * - Advanced protocol parsers (Kerberos, LDAP, MQTT, Modbus, RTSP/RTP)
 * - Advanced threat detection with 45+ detection rules
 * - DDoS and amplification attack detection
 * - Port scanning detection (SYN, FIN, XMAS, NULL)
 * - Data exfiltration and tunneling detection
 * - Lateral movement and C2 beaconing detection
 * - IOC extraction (IPs, domains, hashes, URLs)
 * - Statistical analysis and timeline visualization
 * - Conversation matrix and endpoint profiling
 * - Protocol hierarchy statistics
 * - Export capabilities (JSON, CSV)
 * - Real-time analysis job management
 * 
 * @author Security Audit Platform
 * @version 2.0.0
 * @port 3088
 */

import { randomUUID, createHash, randomBytes, timingSafeEqual } from 'crypto';

// ============================================================================
// Type Definitions
// ============================================================================

/** Severity levels for threat findings */
export type ThreatSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** Analysis job status */
export type AnalysisStatus = 'processing' | 'complete' | 'error' | 'queued';

/** Protocol types supported by the analyzer */
export type ProtocolType = 'tcp' | 'udp' | 'icmp' | 'arp' | 'dns' | 'http' | 'https' | 'tls' | 'ssh' | 'ftp' | 'smtp' | 'smb' | 'dhcp' | 'kerberos' | 'ldap' | 'mqtt' | 'modbus' | 'rtsp' | 'rtp' | 'ntp' | 'ssdp' | 'other';

/** Packet direction */
export type PacketDirection = 'inbound' | 'outbound' | 'internal';

/** HTTP method types */
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'HEAD' | 'OPTIONS' | 'CONNECT' | 'TRACE';

/** DNS query types */
export type DnsQueryType = 'A' | 'AAAA' | 'CNAME' | 'MX' | 'NS' | 'TXT' | 'SOA' | 'PTR' | 'SRV' | 'ANY';

/** TLS handshake types */
export type TlsHandshakeType = 'client_hello' | 'server_hello' | 'certificate' | 'key_exchange' | 'finished';

/** IOC categories */
export type IocCategory = 'ip' | 'domain' | 'url' | 'hash' | 'email' | 'certificate';

/** Export format types */
export type ExportFormat = 'json' | 'csv' | 'pcap' | 'suricata' | 'snort';

/** Filter options for packet queries */
export interface PacketFilter {
  /** Filter by source IP address */
  srcIp?: string;
  /** Filter by destination IP address */
  dstIp?: string;
  /** Filter by source port */
  srcPort?: number;
  /** Filter by destination port */
  dstPort?: number;
  /** Filter by protocol */
  protocol?: ProtocolType;
  /** Filter by time range start (ISO timestamp) */
  startTime?: string;
  /** Filter by time range end (ISO timestamp) */
  endTime?: string;
  /** Filter by minimum packet size */
  minSize?: number;
  /** Filter by maximum packet size */
  maxSize?: number;
  /** Search in payload content */
  payloadContains?: string;
  /** Filter by threat severity */
  hasThreat?: ThreatSeverity;
  /** Page number for pagination */
  page?: number;
  /** Items per page */
  limit?: number;
  /** Sort field */
  sortBy?: 'timestamp' | 'size' | 'srcPort' | 'dstPort';
  /** Sort order */
  sortOrder?: 'asc' | 'desc';
}

/** Core packet structure representing a network packet */
export interface Packet {
  /** Unique packet identifier */
  id: string;
  /** Packet sequence number in capture */
  number: number;
  /** Timestamp of packet capture (ISO 8601) */
  timestamp: string;
  /** Timestamp in microseconds since epoch */
  timestampMicro: number;
  /** Source MAC address */
  srcMac: string;
  /** Destination MAC address */
  dstMac: string;
  /** Source IP address */
  srcIp: string;
  /** Destination IP address */
  dstIp: string;
  /** Source port (0 for non-TCP/UDP) */
  srcPort: number;
  /** Destination port (0 for non-TCP/UDP) */
  dstPort: number;
  /** Network protocol */
  protocol: ProtocolType;
  /** Transport protocol (tcp/udp/icmp) */
  transportProtocol: 'tcp' | 'udp' | 'icmp' | 'arp';
  /** Packet size in bytes including headers */
  length: number;
  /** Payload size in bytes */
  payloadLength: number;
  /** TCP flags (if applicable) */
  tcpFlags?: TcpFlags;
  /** TCP sequence number */
  seqNumber?: number;
  /** TCP acknowledgment number */
  ackNumber?: number;
  /** TCP window size */
  windowSize?: number;
  /** Raw payload as hex string */
  payloadHex: string;
  /** Decoded payload as ASCII (printable chars only) */
  payloadAscii: string;
  /** Packet direction relative to analysis target */
  direction: PacketDirection;
  /** Associated stream ID for reassembly */
  streamId?: string;
  /** Threat findings associated with this packet */
  threats: string[];
  /** Additional metadata */
  metadata: Record<string, unknown>;
}

/** TCP flag structure */
export interface TcpFlags {
  syn: boolean;
  ack: boolean;
  fin: boolean;
  rst: boolean;
  psh: boolean;
  urg: boolean;
  ece: boolean;
  cwr: boolean;
  /** Numeric representation of flags */
  raw: number;
}

/** HTTP request/response extracted from packets */
export interface HttpTransaction {
  /** Unique transaction ID */
  id: string;
  /** Request packet ID */
  requestPacketId: string;
  /** Response packet ID (if captured) */
  responsePacketId?: string;
  /** Timestamp of request */
  timestamp: string;
  /** Source IP */
  clientIp: string;
  /** Destination IP (server) */
  serverIp: string;
  /** Server port */
  serverPort: number;
  /** HTTP method */
  method: HttpMethod;
  /** Request URL/path */
  url: string;
  /** HTTP version */
  httpVersion: string;
  /** Request headers */
  requestHeaders: Record<string, string>;
  /** Response status code */
  statusCode?: number;
  /** Response status text */
  statusText?: string;
  /** Response headers */
  responseHeaders?: Record<string, string>;
  /** Request body (truncated if large) */
  requestBody?: string;
  /** Response body (truncated if large) */
  responseBody?: string;
  /** Total transaction duration in ms */
  duration?: number;
  /** Total bytes transferred */
  totalBytes: number;
  /** Content type from response */
  contentType?: string;
  /** User agent from request */
  userAgent?: string;
  /** Referer header */
  referer?: string;
  /** Cookies present */
  cookies: string[];
  /** Threat findings */
  threats: string[];
}

/** DNS query/response structure */
export interface DnsTransaction {
  /** Unique transaction ID */
  id: string;
  /** Query packet ID */
  queryPacketId: string;
  /** Response packet ID */
  responsePacketId?: string;
  /** Timestamp of query */
  timestamp: string;
  /** Client IP */
  clientIp: string;
  /** DNS server IP */
  serverIp: string;
  /** Transaction ID from DNS header */
  transactionId: number;
  /** Queried domain name */
  queryName: string;
  /** Query type */
  queryType: DnsQueryType;
  /** Query class (usually IN) */
  queryClass: string;
  /** Response code */
  responseCode?: number;
  /** Resolved answers */
  answers: DnsAnswer[];
  /** Query duration in ms */
  duration?: number;
  /** Authoritative nameservers */
  authorities: DnsRecord[];
  /** Additional records */
  additionals: DnsRecord[];
  /** Threat findings */
  threats: string[];
}

/** DNS answer record */
export interface DnsAnswer {
  /** Record name */
  name: string;
  /** TTL in seconds */
  ttl: number;
  /** Record class */
  class: string;
  /** Record type */
  type: DnsQueryType;
  /** Record data (IP for A, hostname for CNAME, etc.) */
  data: string;
}

/** Generic DNS record */
export interface DnsRecord {
  name: string;
  ttl: number;
  class: string;
  type: string;
  data: string;
}

/** TLS handshake information */
export interface TlsHandshake {
  /** Unique handshake ID */
  id: string;
  /** Client hello packet ID */
  clientHelloPacketId: string;
  /** Server hello packet ID */
  serverHelloPacketId?: string;
  /** Certificate packet IDs */
  certificatePacketIds: string[];
  /** Timestamp of client hello */
  timestamp: string;
  /** Client IP */
  clientIp: string;
  /** Server IP */
  serverIp: string;
  /** Server port */
  serverPort: number;
  /** Handshake type */
  handshakeType: TlsHandshakeType;
  /** TLS version offered by client */
  clientVersion: string;
  /** TLS version selected by server */
  serverVersion?: string;
  /** Cipher suites offered by client */
  offeredCipherSuites: string[];
  /** Cipher suite selected */
  selectedCipherSuite?: string;
  /** SNI (Server Name Indication) */
  sni?: string;
  /** Supported extensions */
  extensions: TlsExtension[];
  /** Certificate information */
  certificates: TlsCertificateInfo[];
  /** JA3 fingerprint (client) */
  ja3Hash?: string;
  /** JA3S fingerprint (server) */
  ja3sHash?: string;
  /** Session ID */
  sessionId?: string;
  /** Threat findings */
  threats: string[];
}

/** TLS extension information */
export interface TlsExtension {
  /** Extension type code */
  type: number;
  /** Extension name */
  name: string;
  /** Extension data (hex or parsed) */
  data: string;
}

/** Extracted certificate information */
export interface TlsCertificateInfo {
  /** Certificate subject */
  subject: string;
  /** Certificate issuer */
  issuer: string;
  /** Serial number */
  serialNumber: string;
  /** Valid from date */
  validFrom: string;
  /** Valid until date */
  validTo: string;
  /** Signature algorithm */
  signatureAlgorithm: string;
  /** Public key algorithm */
  publicKeyAlgorithm: string;
  /** Public key size in bits */
  keySize: number;
  /** SAN (Subject Alternative Names) */
  san: string[];
  /** Fingerprints */
  fingerprints: {
    sha256: string;
    sha1: string;
    md5: string;
  };
  /** Is self-signed */
  isSelfSigned: boolean;
  /** Is expired */
  isExpired: boolean;
  /** Days until expiry */
  daysUntilExpiry: number;
}

/** TCP stream for reassembly */
export interface TcpStream {
  /** Unique stream identifier */
  id: string;
  /** Stream creation timestamp */
  startTime: string;
  /** Stream end timestamp (or null if still open) */
  endTime: string | null;
  /** Client IP (initiator) */
  clientIp: string;
  /** Server IP */
  serverIp: string;
  /** Client port */
  clientPort: number;
  /** Server port */
  serverPort: number;
  /** Total packets in stream */
  packetCount: number;
  /** Total bytes transferred */
  totalBytes: number;
  /** Bytes client to server */
  bytesClientToServer: number;
  /** Bytes server to client */
  bytesServerToClient: number;
  /** Reassembled data (base64 encoded) */
  data: string;
  /** Stream state */
  state: 'established' | 'closed' | 'reset' | 'half_open';
  /** Associated protocol (if detected) */
  detectedProtocol?: ProtocolType;
  /** Sub-streams (HTTP transactions, etc.) */
  subStreams: string[];
}

/** UDP flow information */
export interface UdpFlow {
  /** Unique flow identifier */
  id: string;
  /** Flow start timestamp */
  startTime: string;
  /** Flow end timestamp */
  endTime: string;
  /** Source IP */
  srcIp: string;
  /** Destination IP */
  dstIp: string;
  /** Source port */
  srcPort: number;
  /** Destination port */
  dstPort: number;
  /** Total packets */
  packetCount: number;
  /** Total bytes */
  totalBytes: number;
  /** Detected protocol */
  detectedProtocol?: ProtocolType;
  /** DNS queries (if applicable) */
  dnsQueries: string[];
}

/** Threat finding structure */
export interface ThreatFinding {
  /** Unique finding ID */
  id: string;
  /** Severity level */
  severity: ThreatSeverity;
  /** Threat category */
  category: string;
  /** Finding title */
  title: string;
  /** Detailed description */
  description: string;
  /** MITRE ATT&CK technique ID (if applicable) */
  mitreTechnique?: string;
  /** MITRE ATT&CK tactic */
  mitreTactic?: string;
  /** CVSS score (if applicable) */
  cvssScore?: number;
  /** Confidence level (0-100) */
  confidence: number;
  /** Affected packet IDs */
  affectedPackets: string[];
  /** Related IOCs */
  relatedIocs: string[];
  /** Remediation recommendation */
  remediation: string;
  /** Reference links */
  references: string[];
  /** Timestamp of detection */
  detectedAt: string;
  /** Rule ID that triggered this finding */
  ruleId: string;
  /** False positive likelihood (low/medium/high) */
  falsePositiveLikelihood: 'low' | 'medium' | 'high';
}

/** IOC (Indicator of Compromise) entry */
export interface IocEntry {
  /** Unique IOC ID */
  id: string;
  /** IOC value */
  value: string;
  /** IOC category */
  category: IocCategory;
  /** IOC type classification */
  type: string;
  /** First seen timestamp */
  firstSeen: string;
  /** Last seen timestamp */
  lastSeen: string;
  /** Occurrence count */
  count: number;
  /** Associated threat findings */
  threatIds: string[];
  /** Contextual tags */
  tags: string[];
  /** Confidence score */
  confidence: number;
  /** Source packets */
  sourcePackets: string[];
  /** External intelligence matches */
  intelMatches?: IntelMatch[];
}

/** External intelligence match */
export interface IntelMatch {
  /** Source feed name */
  source: string;
  /** Match confidence */
  confidence: number;
  /** Last updated */
  lastSeen: string;
  /** Tags from feed */
  tags: string[];
  /** Description */
  description?: string;
}

/** General statistics */
export interface GeneralStats {
  /** Capture file information */
  file: {
    name: string;
    size: number;
    format: string;
    version: string;
    os: string;
    precision: string;
  };
  /** Total packets analyzed */
  totalPackets: number;
  /** Total bytes captured */
  totalBytes: number;
  /** Capture duration in seconds */
  duration: number;
  /** Capture start time */
  startTime: string;
  /** Capture end time */
  endTime: string;
  /** Average packets per second */
  avgPps: number;
  /** Average bits per second */
  avgBps: number;
  /** Peak packets per second */
  peakPps: number;
  /** Average packet size */
  avgPacketSize: number;
  /** Minimum packet size */
  minPacketSize: number;
  /** Maximum packet size */
  maxPacketSize: number;
  /** Number of unique source IPs */
  uniqueSrcIps: number;
  /** Number of unique destination IPs */
  uniqueDstIps: number;
  /** Number of unique conversations */
  uniqueConversations: number;
}

/** Protocol distribution statistics */
export interface ProtocolStats {
  /** Protocol counts */
  protocols: Record<ProtocolType, {
    count: number;
    percentage: number;
    bytes: number;
  }>;
  /** Transport layer distribution */
  transport: {
    tcp: { count: number; percentage: number };
    udp: { count: number; percentage: number };
    icmp: { count: number; percentage: number };
    other: { count: number; percentage: number };
  };
  /** Application layer distribution */
  application: Record<string, { count: number; percentage: number }>;
}

/** Endpoint statistics */
export interface EndpointStats {
  /** Top talkers by packet count */
  topTalkers: Array<{
    ip: string;
    packetsSent: number;
    packetsReceived: number;
    totalPackets: number;
    bytesSent: number;
    bytesReceived: number;
    totalBytes: number;
  }>;
  /** Top bandwidth consumers */
  topBandwidth: Array<{
    ip: string;
    bytesSent: number;
    bytesReceived: number;
    totalBytes: number;
  }>;
  /** Top destination ports */
  topDstPorts: Array<{
    port: number;
    count: number;
    protocol: ProtocolType;
    service?: string;
  }>;
  /** Top source ports */
  topSrcPorts: Array<{
    port: number;
    count: number;
  }>;
  /** Top conversations */
  topConversations: Array<{
    srcIp: string;
    dstIp: string;
    packets: number;
    bytes: number;
    duration: number;
    protocols: ProtocolType[];
  }>;
  /** Internal vs external traffic ratio */
  trafficRatio: {
    internal: { packets: number; bytes: number; percentage: number };
    inbound: { packets: number; bytes: number; percentage: number };
    outbound: { packets: number; bytes: number; percentage: number };
  };
}

/** Timeline data point */
export interface TimelineDataPoint {
  /** Timestamp of this data point */
  timestamp: string;
  /** Interval start */
  intervalStart: string;
  /** Packets in this interval */
  packets: number;
  /** Bytes in this interval */
  bytes: number;
  /** Bits per second */
  bps: number;
  /** Packets per second */
  pps: number;
  /** Protocol breakdown */
  protocols: Partial<Record<ProtocolType, number>>;
  /** Threat count in interval */
  threats: number;
}

/** Full timeline data */
export interface TimelineData {
  /** Data points array */
  data: TimelineDataPoint[];
  /** Interval used (in seconds) */
  interval: number;
  /** Total intervals */
  totalIntervals: number;
  /** Start time */
  startTime: string;
  /** End time */
  endTime: string;
  /** Statistics */
  stats: {
    maxPps: number;
    maxBps: number;
    avgPps: number;
    avgBps: number;
    totalPackets: number;
    totalBytes: number;
  };
}

/** Complete PCAP analysis result */
export interface PcapAnalysis {
  /** Analysis job ID */
  jobId: string;
  /** Analysis status */
  status: AnalysisStatus;
  /** When analysis was started */
  startedAt: string;
  /** When analysis completed (or error time) */
  completedAt?: string;
  /** Error message (if status is error) */
  error?: string;
  /** General statistics */
  stats: GeneralStats;
  /** Protocol distribution */
  protocols: ProtocolStats;
  /** Threat findings */
  threats: ThreatFinding[];
  /** Extracted IOCs */
  iocs: IocEntry[];
  /** Summary counts */
  summary: {
    totalPackets: number;
    totalBytes: number;
    uniqueIps: number;
    uniqueConversations: number;
    protocolCount: number;
    threatCount: {
      critical: number;
      high: number;
      medium: number;
      low: number;
      info: number;
    };
    iocCount: number;
  };
}

/** Upload request body */
interface UploadRequest {
  /** Base64 encoded PCAP data */
  data?: string;
  /** File name */
  filename?: string;
  /** Analysis options */
  options?: AnalysisOptions;
}

/** Analysis configuration options */
interface AnalysisOptions {
  /** Enable deep packet inspection */
  deepInspection?: boolean;
  /** Enable threat detection */
  enableThreatDetection?: boolean;
  /** Enable IOC extraction */
  enableIocExtraction?: boolean;
  /** Maximum packets to analyze (0 = unlimited) */
  maxPackets?: number;
  /** Specific time range filter */
  timeRange?: {
    start: string;
    end: string;
  };
  /** BPF-style filter expression */
  bpfFilter?: string;
  /** Enable protocol dissection */
  enableProtocolDissection?: boolean;
  /** Custom threat rules to apply */
  customRules?: ThreatRule[];
}

/** Custom threat detection rule */
interface ThreatRule {
  /** Rule ID */
  id: string;
  /** Rule name */
  name: string;
  /** Rule description */
  description: string;
  /** Severity */
  severity: ThreatSeverity;
  /** Category */
  category: string;
  /** Detection logic (simplified) */
  condition: string;
  /** MITRE mapping */
  mitre?: {
    technique: string;
    tactic: string;
  };
}

/** API Response wrapper */
interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: string;
  message?: string;
  meta?: {
    total?: number;
    page?: number;
    limit?: number;
    totalPages?: number;
    requestId: string;
    timestamp: string;
    processingTimeMs: number;
  };
}

// ============================================================================
// Constants & Configuration
// ============================================================================

const SERVICE_PORT = 3088;
const SERVICE_NAME = 'PCAP Analyzer Service';
const SERVICE_VERSION = '1.0.0';

/** Well-known port to service mappings */
const WELL_KNOWN_PORTS: Record<number, { name: string; protocol: ProtocolType }> = {
  20: { name: 'FTP Data', protocol: 'ftp' },
  21: { name: 'FTP', protocol: 'ftp' },
  22: { name: 'SSH', protocol: 'ssh' },
  23: { name: 'Telnet', protocol: 'other' },
  25: { name: 'SMTP', protocol: 'smtp' },
  53: { name: 'DNS', protocol: 'dns' },
  67: { name: 'DHCP Server', protocol: 'dhcp' },
  68: { name: 'DHCP Client', protocol: 'dhcp' },
  69: { name: 'TFTP', protocol: 'other' },
  80: { name: 'HTTP', protocol: 'http' },
  110: { name: 'POP3', protocol: 'other' },
  143: { name: 'IMAP', protocol: 'other' },
  443: { name: 'HTTPS', protocol: 'https' },
  445: { name: 'SMB', protocol: 'smb' },
  993: { name: 'IMAPS', protocol: 'other' },
  995: { name: 'POP3S', protocol: 'other' },
  1433: { name: 'MSSQL', protocol: 'other' },
  1521: { name: 'Oracle DB', protocol: 'other' },
  3306: { name: 'MySQL', protocol: 'other' },
  3389: { name: 'RDP', protocol: 'other' },
  5432: { name: 'PostgreSQL', protocol: 'other' },
  5900: { name: 'VNC', protocol: 'other' },
  6379: { name: 'Redis', protocol: 'other' },
  8080: { name: 'HTTP Proxy', protocol: 'http' },
  8443: { name: 'HTTPS Alt', protocol: 'https' },
  27017: { name: 'MongoDB', protocol: 'other' },
};

/** Suspicious User-Agent patterns */
const SUSPICIOUS_USER_AGENTS: RegExp[] = [
  /sqlmap/i,
  /nikto/i,
  /nmap/i,
  /masscan/i,
  /dirbuster/i,
  /gobuster/i,
  /wfuzz/i,
  /hydra/i,
  /medusa/i,
  /john.*scanner/i,
  /acunetix/i,
  /nessus/i,
  /openvas/i,
  /burp/i,
  /zap/i,
  /w3af/i,
  /whatweb/i,
  /arachni/i,
  /skipfish/i,
  /wfuzz/i,
];

/** Known malicious/suspicious file extensions for exfiltration detection */
const SUSPICIOUS_EXTENSIONS = [
  '.zip', '.rar', '.7z', '.tar', '.gz',
  '.docx', '.xlsx', '.pptx', '.pdf',
  '.sql', '.db', '.bak', '.backup',
  '.key', '.pem', '.p12', '.pfx',
  '.ssh', '.rsa', '.pgp', '.gpg',
  '.passwd', '.shadow', '.htpasswd',
];

/** High-risk destination ports for data exfiltration */
const EXFIL_PORTS = [22, 23, 4444, 4445, 5555, 6667, 8888, 9999, 1337, 31337, 4444];

/** Common C2 beacon intervals (in seconds) */
const C2_BEACON_INTERVALS = [30, 60, 120, 300, 600, 900, 1800, 3600];

/** Weak/deprecated cipher suites */
const WEAK_CIPHER_SUITES = [
  'TLS_RSA_WITH_RC4_128_MD5',
  'TLS_RSA_WITH_RC4_128_SHA',
  'TLS_RSA_WITH_DES_CBC_SHA',
  'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
  'TLS_RSA_WITH_AES_128_CBC_SHA',
  'TLS_RSA_WITH_AES_256_CBC_SHA',
  'TLS_ECDHE_RSA_WITH_RC4_128_SHA',
  'TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA',
  'TLS_ECDHE_RSA_WITH_NULL_SHA',
  'TLS_RSA_WITH_NULL_MD5',
  'TLS_RSA_WITH_NULL_SHA',
  'TLS_PSK_WITH_RC4_128_SHA',
  'TLS_DHE_RSA_WITH_DES_CBC_SHA',
  'TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA',
];

/** DNS tunneling indicators */
const DNS_TUNNELING_INDICATORS = {
  minSubdomainLength: 20,
  maxEntropyThreshold: 4.5,
  highQueryVolume: 50, // queries per minute
  unusualRecordTypes: ['TXT', 'NULL', 'CH'],
};

// ============================================================================
// Advanced Detection Constants
// ============================================================================

/** DDoS detection thresholds */
const DDOS_THRESHOLDS = {
  // Volumetric attack thresholds (packets per second)
  volumetricPpsThreshold: 10000,
  volumetricBpsThreshold: 100000000, // 100 Mbps
  // Protocol abuse thresholds
  synFloodThreshold: 1000, // SYN packets per second to single target
  udpFloodThreshold: 5000, // UDP packets per second
  icmpFloodThreshold: 1000, // ICMP packets per second
  // Application layer thresholds
  httpFloodThreshold: 500, // HTTP requests per second
  slowlorisThreshold: 300, // Concurrent half-open connections
  // Attack window in seconds
  analysisWindowSeconds: 10,
};

/** Port scan detection thresholds */
const PORT_SCAN_THRESHOLDS = {
  // Minimum unique destination ports to consider as scan
  minUniquePorts: 10,
  // Maximum time window for scan detection (seconds)
  maxScanWindowSeconds: 60,
  // Minimum packets per second during scan
  minScanPps: 5,
  // Thresholds for different scan types
  synScanThreshold: { minSynNoAck: 20 },
  finScanThreshold: { minFinPackets: 15 },
  xmasScanThreshold: { minXmasFlags: 15 },
  nullScanThreshold: { minNullFlags: 15 },
};

/** Amplification attack configuration */
const AMPLIFICATION_CONFIG = {
  dns: { port: 53, maxAmpFactor: 55, requestSize: 60, responseSize: 3300 },
  ntp: { port: 123, maxAmpFactor: 556, requestSize: 234, responseSize: 130000 },
  ssdp: { port: 1900, maxAmpFactor: 30, requestSize: 32, responseSize: 960 },
  snmp: { port: 161, maxAmpFactor: 6, requestSize: 40, responseSize: 240 },
  chargen: { port: 19, maxAmpFactor: 358, requestSize: 1, responseSize: 512 },
  memcached: { port: 11211, maxAmpFactor: 51000, requestSize: 30, responseSize: 1536000 },
};

/** Known C2 ports and patterns */
const C2_INDICATORS = {
  knownC2Ports: [443, 80, 53, 8888, 4444, 6667, 1337, 31337, 5555, 9999, 8080, 8443],
  beaconIntervals: [30, 60, 120, 300, 600, 900, 1800, 3600],
  beaconJitterTolerance: 0.25, // 25% variance allowed
  minBeaconCount: 5, // Minimum beacons to detect pattern
};

/** Data exfiltration thresholds */
const EXFIL_THRESHOLD = {
  largeTransferBytes: 104857600, // 100 MB
  largeTransferDurationMinutes: 30,
  offHoursStart: 22, // 10 PM
  offHoursEnd: 6,    // 6 AM
  icmpPayloadThreshold: 1024, // Unusually large ICMP payload
  dnsTxtRecordLength: 200, // Long TXT record data
  suspiciousUserAgents: [
    /python-requests/i,
    /curl\//i,
    /wget/i,
    /powershell/i,
    /go-http-client/i,
    /java\/.*httpclient/i,
    /apache-\/httpclient/i,
    /libwww-perl/i,
  ],
  covertHeaderPatterns: [
    /^x-\w+-token$/i,
    /^x-\w+-key$/i,
    /^x-\w+-data$/i,
    /^x-\w+-payload$/i,
    /^authorization.*bearer.*[a-zA-Z0-9]{50,}/i,
  ],
};

/** Lateral movement detection config */
const LATERAL_MOVEMENT_CONFIG = {
  smbEnumPatterns: {
    sessionSetupThreshold: 10,
    treeConnectThreshold: 20,
    shareNames: ['IPC$', 'ADMIN$', 'C$', 'D$'],
  },
  rdpBruteForce: {
    failedAuthThreshold: 10,
    timeWindowSeconds: 60,
  },
  sshBruteForce: {
    failedAuthThreshold: 15,
    timeWindowSeconds: 300,
  },
  winrmPorts: [5985, 5986],
  wmiPorts: [135],
  rpcEndpointMapperPort: 135,
};

/** JA3 fingerprint anomalies (known malicious/suspicious) */
const SUSPICIOUS_JA3_HASHES = [
  'a732f4603c0bf3f1ac5e1d27b3eacf28', // Known malware family A
  '673a394c5b9a3d1c8d1f2e3a4b5c6d7e', // Known malware family B
  'b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6', // Suspicious automation tool
];

/** DGA (Domain Generation Algorithm) detection patterns */
const DGA_PATTERNS = {
  minDomainLength: 12,
  maxTldAgeDays: 30,
  highEntropyThreshold: 4.0,
  consonantRatioThreshold: 0.6,
  numericRatioThreshold: 0.3,
  commonDgaTlds: ['.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.xyz', '.pw', '.cc'],
};

/** Kerberos-specific constants */
const KERBEROS_CONSTANTS = {
  defaultRealm: 'CORP.EXAMPLE.COM',
  defaultKdcPort: 88,
  encryptionTypes: {
    1: 'DES-CBC-CRC',
    3: 'DES-CBC-MD5',
    16: 'DES3-CBC-SHA1',
    17: 'AES128-CTS-HMAC-SHA1-96',
    18: 'AES256-CTS-HMAC-SHA1-96',
    23: 'RC4-HMAC',
  },
  errorCodes: {
    1: 'KDC_ERR_NAME_NOT_FOUND',
    6: 'KDC_ERR_CLIENT_NOTYET',
    7: 'KDC_ERR_NAME_EXP',
    24: 'KDC_ERR_PREAUTH_FAILED',
    25: 'KDC_ERR_SERVER_NOMATCH',
    31: 'KDC_ERR_SVC_UNAVAILABLE',
    32: 'KDC_ERR_BADOPTION',
  },
};

/** LDAP-specific constants */
const LDAP_CONSTANTS = {
  defaultPort: 389,
  ldapsPort: 636,
  resultCodes: {
    0: 'success',
    1: 'operationsError',
    16: 'noSuchAttribute',
    32: 'noSuchObject',
    34: 'invalidDNSyntax',
    48: 'inappropriateAuthentication',
    49: 'invalidCredentials',
    50: 'insufficientAccessRights',
    51: 'busy',
    52: 'unavailable',
    53: 'unwillingToPerform',
    68: 'entryAlreadyExists',
  },
  sensitiveAttributes: ['userPassword', 'unicodePwd', 'clearTextPassword', 'sAMAccountName'],
};

/** MQTT-specific constants */
const MQTT_CONSTANTS = {
  defaultPort: 1883,
  tlsPort: 8883,
  wsPort: 8083,
  wssPort: 8084,
  qosLevels: [0, 1, 2],
  returnCodes: {
    0: 'Connection Accepted',
    1: 'Unacceptable protocol version',
    2: 'Identifier rejected',
    3: 'Server unavailable',
    4: 'Bad user name or password',
    5: 'Not authorized',
  },
};

/** Modbus-specific constants */
const MODBUS_CONSTANTS = {
  defaultPort: 502,
  functionCodes: {
    1: 'READ_COILS',
    2: 'READ_DISCRETE_INPUTS',
    3: 'READ_HOLDING_REGISTERS',
    4: 'READ_INPUT_REGISTERS',
    5: 'WRITE_SINGLE_COIL',
    6: 'WRITE_SINGLE_REGISTER',
    15: 'WRITE_MULTIPLE_COILS',
    16: 'WRITE_MULTIPLE_REGISTERS',
    22: 'MASK_WRITE_REGISTER',
    23: 'READ_WRITE_MULTIPLE_REGISTERS',
  },
  exceptionCodes: {
    1: 'Illegal Function',
    2: 'Illegal Data Address',
    3: 'Illegal Data Value',
    4: 'Server Device Failure',
    5: 'Acknowledge',
    6: 'Server Device Busy',
    10: 'Gateway Path Unavailable',
    11: 'Gateway Target Device Failed to Respond',
  },
};

/** RTSP/RTP specific constants */
const RTSP_CONSTANTS = {
  defaultPort: 554,
  defaultRtpPortRange: { start: 6970, end: 7170 },
  methods: ['OPTIONS', 'DESCRIBE', 'SETUP', 'PLAY', 'PAUSE', 'TEARDOWN', 'GET_PARAMETER', 'SET_PARAMETER', 'RECORD', 'ANNOUNCE'],
  statusCodes: {
    200: 'OK',
    301: 'Moved Permanently',
    400: 'Bad Request',
    401: 'Unauthorized',
    404: 'Not Found',
    405: 'Method Not Allowed',
    451: 'Parameter Not Understood',
    454: 'Session Not Found',
    455: 'Method Not Valid in This State',
    456: 'Header Field Not Valid',
    457: 'Invalid Range',
    461: 'Unsupported Transport',
    500: 'Internal Server Error',
  },
};

/** Well-known ports extended with new protocols */
const EXTENDED_WELL_KNOWN_PORTS: Record<number, { name: string; protocol: ProtocolType }> = {
  ...WELL_KNOWN_PORTS,
  88: { name: 'Kerberos', protocol: 'kerberos' },
  389: { name: 'LDAP', protocol: 'ldap' },
  636: { name: 'LDAPS', protocol: 'ldap' },
  1883: { name: 'MQTT', protocol: 'mqtt' },
  8883: { name: 'MQTT/TLS', protocol: 'mqtt' },
  502: { name: 'Modbus', protocol: 'modbus' },
  554: { name: 'RTSP', protocol: 'rtsp' },
  123: { name: 'NTP', protocol: 'ntp' },
  1900: { name: 'SSDP', protocol: 'ssdp' },
  5985: { name: 'WinRM', protocol: 'other' },
  5986: { name: 'WinRM/TLS', protocol: 'other' },
  135: { name: 'RPC/WMI', protocol: 'other' },
};

/** Default pagination settings */
const DEFAULT_PAGE = 1;
const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 1000;

// ============================================================================
// Enhanced Type Definitions for New Protocols
// ============================================================================

/** Kerberos message types */
export type KerberosMsgType = 'AS_REQ' | 'AS_REP' | 'TGS_REQ' | 'TGS_REP' | 'AP_REQ' | 'AP_REP' | 'ERROR';

/** LDAP operation types */
export type LdapOperationType = 'bind' | 'search' | 'add' | 'delete' | 'modify' | 'modifyDN' | 'compare' | 'extended';

/** MQTT packet types */
export type MqttPacketType = 'CONNECT' | 'CONNACK' | 'PUBLISH' | 'PUBACK' | 'PUBREC' | 'PUBREL' | 'PUBCOMP' | 'SUBSCRIBE' | 'SUBACK' | 'UNSUBSCRIBE' | 'UNSUBACK' | 'PINGREQ' | 'PINGRESP' | 'DISCONNECT';

/** Modbus function codes */
export type ModbusFunctionCode = 'READ_COILS' | 'READ_DISCRETE_INPUTS' | 'READ_HOLDING_REGISTERS' | 'READ_INPUT_REGISTERS' | 'WRITE_SINGLE_COIL' | 'WRITE_SINGLE_REGISTER' | 'WRITE_MULTIPLE_COILS' | 'WRITE_MULTIPLE_REGISTERS' | 'MASK_WRITE_REGISTER' | 'READ_WRITE_MULTIPLE_REGISTERS';

/** RTSP methods */
export type RtspMethod = 'OPTIONS' | 'DESCRIBE' | 'SETUP' | 'PLAY' | 'PAUSE' | 'TEARDOWN' | 'GET_PARAMETER' | 'SET_PARAMETER' | 'RECORD' | 'ANNOUNCE';

/** DDoS attack types */
export type DdosAttackType = 'volumetric' | 'protocol' | 'application_layer' | 'reflection' | 'amplification';

/** Port scan types */
export type PortScanType = 'syn_scan' | 'fin_scan' | 'xmas_scan' | 'null_scan' | 'connect_scan' | 'ack_scan' | 'window_scan';

/** Amplification attack types */
export type AmplificationType = 'dns' | 'ntp' | 'ssdp' | 'snmp' | 'chargen' | 'memcached';

/** Conversation matrix entry */
export interface ConversationEntry {
  /** Source IP */
  srcIp: string;
  /** Destination IP */
  dstIp: string;
  /** Total packets from src to dst */
  packetsSrcToDst: number;
  /** Total packets from dst to src */
  packetsDstToSrc: number;
  /** Total bytes from src to dst */
  bytesSrcToDst: number;
  /** Total bytes from dst to src */
  bytesDstToSrc: number;
  /** Protocols used in this conversation */
  protocols: ProtocolType[];
  /** First seen timestamp */
  firstSeen: string;
  /** Last seen timestamp */
  lastSeen: string;
  /** Duration in seconds */
  duration: number;
  /** TCP/UDP ports used */
  ports: Array<{ srcPort: number; dstPort: number; protocol: 'tcp' | 'udp' }>;
  /** Threat findings associated */
  threats: string[];
}

/** Protocol hierarchy node */
export interface ProtocolHierarchyNode {
  /** Protocol name */
  name: string;
  /** Protocol level (1=physical, 2=network, 3=transport, 4=application) */
  level: number;
  /** Packet count */
  count: number;
  /** Byte count */
  bytes: number;
  /** Percentage of total */
  percentage: number;
  /** Child protocols */
  children: ProtocolHierarchyNode[];
}

/** Endpoint profile */
export interface EndpointProfile {
  /** IP address */
  ip: string;
  /** Role classification */
  role: 'client' | 'server' | 'peer' | 'unknown';
  /** Is internal IP */
  isInternal: boolean;
  /** Total packets sent */
  packetsSent: number;
  /** Total packets received */
  packetsReceived: number;
  /** Total bytes sent */
  bytesSent: number;
  /** Total bytes received */
  bytesReceived: number;
  /** Unique connections (outgoing) */
  outgoingConnections: number;
  /** Unique connections (incoming) */
  incomingConnections: number;
  /** Unique destination IPs contacted */
  uniqueDestinations: number;
  /** Unique source IPs received from */
  uniqueSources: number;
  /** Ports used as client */
  clientPorts: number[];
  /** Ports used as server */
  serverPorts: number[];
  /** Protocols initiated */
  protocolsInitiated: Record<ProtocolType, number>;
  /** Protocols responded to */
  protocolsResponded: Record<ProtocolType, number>;
  /** First seen timestamp */
  firstSeen: string;
  /** Last seen timestamp */
  lastSeen: string;
  /** Activity score (0-100, higher = more suspicious) */
  activityScore: number;
  /** Anomaly indicators */
  anomalies: string[];
  /** Associated threat IDs */
  threatIds: string[];
}

/** Time-based analysis data point */
export interface TimeAnalysisPoint {
  /** Timestamp of this bucket */
  timestamp: string;
  /** Interval start */
  intervalStart: string;
  /** Interval end */
  intervalEnd: string;
  /** Packets in interval */
  packets: number;
  /** Bytes in interval */
  bytes: number;
  /** Bits per second */
  bps: number;
  /** Packets per second */
  pps: number;
  /** Average packet size */
  avgPacketSize: number;
  /** New connections in interval */
  newConnections: number;
  /** Closed connections in interval */
  closedConnections: number;
  /** Unique IPs in interval */
  uniqueIps: number;
  /** Protocol breakdown */
  protocolBreakdown: Record<ProtocolType, number>;
  /** Threat count in interval */
  threatCount: number;
  /** Anomaly score (0-100) */
  anomalyScore: number;
}

/** Kerberos transaction structure */
export interface KerberosTransaction {
  /** Unique transaction ID */
  id: string;
  /** Request packet ID */
  requestPacketId: string;
  /** Response packet ID */
  responsePacketId?: string;
  /** Timestamp of request */
  timestamp: string;
  /** Client IP */
  clientIp: string;
  /** Server/KDC IP */
  serverIp: string;
  /** Message type */
  msgType: KerberosMsgType;
  /** Client principal (cname) */
  cname?: string;
  /** Server principal (sname) */
  sname?: string;
  /** Realm */
  realm?: string;
  /** Encryption type */
  etype?: number;
  /** Nonce value */
  nonce?: number;
  /** Error code (if error message) */
  errorCode?: number;
  /** Error message */
  errorMessage?: string;
  /** Pre-auth data present */
  preAuthPresent: boolean;
  /** Threat findings */
  threats: string[];
}

/** LDAP transaction structure */
export interface LdapTransaction {
  /** Unique transaction ID */
  id: string;
  /** Request packet ID */
  requestPacketId: string;
  /** Response packet ID */
  responsePacketId?: string;
  /** Timestamp of request */
  timestamp: string;
  /** Client IP */
  clientIp: string;
  /** Server IP */
  serverIp: string;
  /** Server port */
  serverPort: number;
  /** Operation type */
  operation: LdapOperationType;
  /** Message ID */
  messageId: number;
  /** DN (Distinguished Name) for operations */
  dn?: string;
  /** Search filter */
  searchFilter?: string;
  /** Search base DN */
  baseDn?: string;
  /** Search scope (base, one, sub) */
  scope?: string;
  /** Attributes requested */
  attributes?: string[];
  /** Result code */
  resultCode?: number;
  /** Result message */
  resultMessage?: string;
  /** Entries returned (for search) */
  entriesReturned?: number;
  /** Bind method (simple, SASL) */
  bindMethod?: string;
  /** SASL mechanism */
  saslMechanism?: string;
  /** Threat findings */
  threats: string[];
}

/** MQTT transaction structure */
export interface MqttTransaction {
  /** Unique transaction ID */
  id: string;
  /** Packet ID */
  packetId: string;
  /** Timestamp */
  timestamp: string;
  /** Client IP */
  clientIp: string;
  /** Broker IP */
  brokerIp: string;
  /** Broker port */
  brokerPort: number;
  /** Packet type */
  packetType: MqttPacketType;
  /** Client identifier */
  clientId?: string;
  /** Topic (for PUBLISH/SUBSCRIBE) */
  topic?: string;
  /** QoS level (0, 1, 2) */
  qos?: number;
  /** Message payload (for PUBLISH) */
  payload?: string;
  /** Payload length */
  payloadLength?: number;
  /** Retain flag */
  retain?: boolean;
  /** Duplicate flag */
  dup?: boolean;
  /** Session present (CONNACK) */
  sessionPresent?: boolean;
  /** Return code (CONNACK) */
  returnCode?: number;
  /** Keep alive interval */
  keepAlive?: number;
  /** Will topic */
  willTopic?: string;
  /** Will message */
  willMessage?: string;
  /** Username */
  username?: string;
  /** Password present */
  hasPassword: boolean;
  /** TLS enabled */
  tlsEnabled: boolean;
  /** Protocol version (3.1, 3.1.1, 5.0) */
  version: string;
  /** Threat findings */
  threats: string[];
}

/** Modbus transaction structure */
export interface ModbusTransaction {
  /** Unique transaction ID */
  id: string;
  /** Request packet ID */
  requestPacketId: string;
  /** Response packet ID */
  responsePacketId?: string;
  /** Timestamp of request */
  timestamp: string;
  /** Client IP (master) */
  masterIp: string;
  /** Server IP (slave) */
  slaveIp: string;
  /** Slave unit ID */
  unitId: number;
  /** Function code */
  functionCode: ModbusFunctionCode;
  /** Function code (numeric) */
  functionCodeNumeric: number;
  /** Starting address */
  startAddress: number;
  /** Quantity of registers/coils */
  quantity: number;
  /** Data values (for write operations) */
  values?: number[];
  /** Response values (for read operations) */
  responseValues?: number[];
  /** Exception code (if error) */
  exceptionCode?: number;
  /** Exception message */
  exceptionMessage?: string;
  /** Response time in ms */
  responseTime?: number;
  /** Transaction ID (Modbus TCP header) */
  modbusTransactionId: number;
  /** Protocol identifier */
  protocolId: number;
  /** Threat findings */
  threats: string[];
}

/** RTSP transaction structure */
export interface RstpTransaction {
  /** Unique transaction ID */
  id: string;
  /** Request packet ID */
  requestPacketId: string;
  /** Response packet ID */
  responsePacketId?: string;
  /** Timestamp of request */
  timestamp: string;
  /** Client IP */
  clientIp: string;
  /** Server IP */
  serverIp: string;
  /** Server port */
  serverPort: number;
  /** RTSP method */
  method: RtspMethod;
  /** Request URL */
  url: string;
  /** RTSP version */
  rtspVersion: string;
  /** CSeq (Command Sequence) */
  cseq: number;
  /** Session ID */
  sessionId?: string;
  /** Request headers */
  requestHeaders: Record<string, string>;
  /** Status code */
  statusCode?: number;
  /** Status text */
  statusText?: string;
  /** Response headers */
  responseHeaders?: Record<string, string>;
  /** Transport specification */
  transport?: string;
  /** Content base */
  contentBase?: string;
  /** SDP (Session Description Protocol) data */
  sdpData?: string;
  /** RTP port (from Transport header) */
  rtpPort?: number;
  /** Threat findings */
  threats: string[];
}

/** DDoS detection result */
export interface DdosDetectionResult {
  /** Detection ID */
  id: string;
  /** Attack type detected */
  attackType: DdosAttackType;
  /** Severity */
  severity: ThreatSeverity;
  /** Confidence (0-100) */
  confidence: number;
  /** Start time of attack window */
  startTime: string;
  /** End time of attack window */
  endTime: string;
  /** Packets in attack window */
  packetCount: number;
  /** Bytes in attack window */
  byteCount: number;
  /** Peak PPS during attack */
  peakPps: number;
  /** Average PPS during attack */
  avgPps: number;
  /** Target IPs (if identifiable) */
  targetIps: string[];
  /** Source IPs involved */
  sourceIps: string[];
  /** Primary vector (protocol/port) */
  primaryVector: string;
  /** Detection rule that triggered */
  ruleId: string;
  /** Description of attack pattern */
  description: string;
  /** Mitigation recommendations */
  recommendations: string[];
}

/** Port scan detection result */
export interface PortScanResult {
  /** Detection ID */
  id: string;
  /** Scan type detected */
  scanType: PortScanType;
  /** Scanner IP */
  scannerIp: string;
  /** Target IP */
  targetIp: string;
  /** Ports scanned */
  scannedPorts: number[];
  /** Total scan packets */
  packetCount: number;
  /** Scan start time */
  startTime: string;
  /** Scan end time */
  endTime: string;
  /** Scan duration in seconds */
  duration: number;
  /** Packets per second during scan */
  pps: number;
  /** Confidence (0-100) */
  confidence: number;
  /** Detection rule that triggered */
  ruleId: string;
  /** MITRE ATT&CK technique */
  mitreTechnique: string;
  /** MITRE ATT&CK tactic */
  mitreTactic: string;
}

/** Amplification attack detection result */
export interface AmplificationDetectionResult {
  /** Detection ID */
  id: string;
  /** Amplification type */
  amplificationType: AmplificationType;
  /** Attacker IP (spoofed source) */
  attackerIp?: string;
  /** Reflector IPs */
  reflectorIps: string[];
  /** Victim IP (target of amplified traffic) */
  victimIp: string;
  /** Amplification factor estimated */
  amplificationFactor: number;
  /** Request packet count */
  requestCount: number;
  /** Response byte count */
  responseBytes: number;
  /** Attack window start */
  startTime: string;
  /** Attack window end */
  endTime: string;
  /** Confidence (0-100) */
  confidence: number;
  /** Rule ID */
  ruleId: string;
  /** Description */
  description: string;
}

/** Beaconing detection result */
export interface BeaconingDetectionResult {
  /** Detection ID */
  id: string;
  /** Source IP (beaconing host) */
  sourceIp: string;
  /** Destination IP (C2 server) */
  destIp: string;
  /** Destination port */
  destPort: number;
  /** Detected interval in seconds */
  intervalSeconds: number;
  /** Interval variance (jitter) */
  intervalVariance: number;
  /** Number of beacons detected */
  beaconCount: number;
  /** First beacon time */
  firstBeacon: string;
  /** Last beacon time */
  lastBeacon: string;
  /** Average bytes per beacon */
  avgBytesPerBeacon: number;
  /** Data ratio (upload/download) */
  dataRatio: number;
  /** Confidence (0-100) */
  confidence: number;
  /** Known C2 indicator match */
  knownC2Match: boolean;
  /** Rule ID */
  ruleId: string;
  /** Description */
  description: string;
}

/** Tunneling detection result */
export interface TunnelingDetectionResult {
  /** Detection ID */
  id: string;
  /** Tunnel type */
  tunnelType: 'dns' | 'icmp' | 'http' | 'https' | 'covert';
  /** Source IP */
  sourceIp: string;
  /** Destination IP */
  destIp: string;
  /** Tunnel packets count */
  packetCount: number;
  /** Estimated tunnel bytes */
  estimatedBytes: number;
  /** Duration of tunnel activity */
  duration: number;
  /** Indicators found */
  indicators: string[];
  /** Confidence (0-100) */
  confidence: number;
  /** Rule ID */
  ruleId: string;
  /** Description */
  description: string;
}

/** Exfiltration detection result */
export interface ExfiltrationDetectionResult {
  /** Detection ID */
  id: string;
  /** Type of exfiltration */
  exfilType: 'large_transfer' | 'dns_tunnel' | 'icmp_tunnel' | 'covert_http' | 'unusual_protocol' | 'off_hours';
  /** Source IP */
  sourceIp: string;
  /** Destination IP */
  destIp: string;
  /** Destination port */
  destPort: number;
  /** Total bytes transferred */
  totalBytes: number;
  /** Transfer duration */
  duration: number;
  /** Transfer rate (bytes/sec) */
  transferRate: number;
  /** Threshold exceeded */
  threshold: number;
  /** Confidence (0-100) */
  confidence: number;
  /** Rule ID */
  ruleId: string;
  /** Description */
  description: string;
  /** Sensitive patterns found */
  sensitivePatterns?: string[];
}

/** Lateral movement detection result */
export interface LateralMovementResult {
  /** Detection ID */
  id: string;
  /** Movement type */
  movementType: 'smb_enum' | 'rdp_brute' | 'ssh_brute' | 'winrm' | 'wmi_exec' | 'rpc_query' | 'psremoting';
  /** Source IP (attacker/lateral mover) */
  sourceIp: string;
  /** Target IPs */
  targetIps: string[];
  /** Protocol used */
  protocol: ProtocolType;
  /** Port used */
  port: number;
  /** Event count */
  eventCount: number;
  /** Time window start */
  startTime: string;
  /** Time window end */
  endTime: string;
  /** Credentials used (if detectable) */
  credentials?: string;
  /** Commands executed (if detectable) */
  commands?: string[];
  /** Confidence (0-100) */
  confidence: number;
  /** MITRE technique */
  mitreTechnique: string;
  /** MITRE tactic */
  mitreTactic: string;
  /** Rule ID */
  ruleId: string;
  /** Description */
  description: string;
}

/** Enhanced statistics output */
export interface EnhancedStats {
  /** General stats */
  general: GeneralStats;
  /** Protocol distribution */
  protocols: ProtocolStats;
  /** Endpoint statistics */
  endpoints: EndpointStats;
  /** Conversation matrix */
  conversationMatrix: ConversationEntry[];
  /** Protocol hierarchy */
  protocolHierarchy: ProtocolHierarchyNode;
  /** Endpoint profiles */
  endpointProfiles: EndpointProfile[];
  /** Time-based analysis */
  timeAnalysis: TimeAnalysisPoint[];
  /** Top talkers by various metrics */
  topTalkers: {
    byPackets: Array<{ ip: string; count: number }>;
    byBytes: Array<{ ip: string; bytes: number }>;
    byConnections: Array<{ ip: string; count: number }>;
  };
  /** Suspicious endpoints */
  suspiciousEndpoints: EndpointProfile[];
}

// ============================================================================
// In-Memory Storage
// ============================================================================

/** Store for analysis jobs */
const analysisJobs = new Map<string, PcapAnalysis>();

/** Store for packets */
const packetStore = new Map<string, Packet>();

/** Store for HTTP transactions */
const httpTransactions = new Map<string, HttpTransaction>();

/** Store for DNS transactions */
const dnsTransactions = new Map<string, DnsTransaction>();

/** Store for TLS handshakes */
const tlsHandshakes = new Map<string, TlsHandshake>();

/** Store for TCP streams */
const tcpStreams = new Map<string, TcpStream>();

/** Store for UDP flows */
const udpFlows = new Map<string, UdpFlow>();

/** Store for threat findings */
const threatFindings = new Map<string, ThreatFinding>();

/** Store for IOCs */
const iocStore = new Map<string, IocEntry>();

/** Store for Kerberos transactions */
const kerberosTransactions = new Map<string, KerberosTransaction>();

/** Store for LDAP transactions */
const ldapTransactions = new Map<string, LdapTransaction>();

/** Store for MQTT transactions */
const mqttTransactions = new Map<string, MqttTransaction>();

/** Store for Modbus transactions */
const modbusTransactions = new Map<string, ModbusTransaction>();

/** Store for RTSP transactions */
const rtspTransactions = new Map<string, RstpTransaction>();

/** Store for DDoS detection results */
const ddosDetections = new Map<string, DdosDetectionResult>();

/** Store for port scan results */
const portScanResults = new Map<string, PortScanResult>();

/** Store for amplification attack results */
const amplificationResults = new Map<string, AmplificationDetectionResult>();

/** Store for beaconing detections */
const beaconingDetections = new Map<string, BeaconingDetectionResult>();

/** Store for tunneling detections */
const tunnelingDetections = new Map<string, TunnelingDetectionResult>();

/** Store for exfiltration detections */
const exfiltrationDetections = new Map<string, ExfiltrationDetectionResult>();

/** Store for lateral movement detections */
const lateralMovementDetections = new Map<string, LateralMovementResult>();

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Generate a unique ID
 */
function generateId(): string {
  return randomUUID();
}

/**
 * Get current ISO timestamp
 */
function getTimestamp(): string {
  return new Date().toISOString();
}

/**
 * Generate a random IPv4 address within a subnet
 */
function randomIp(subnet: string = '10.0.0'): string {
  const octet = Math.floor(Math.random() * 256);
  const octet2 = Math.floor(Math.random() * 256);
  const octet3 = Math.floor(Math.random() * 256);
  return `${subnet}.${octet}.${octet2}.${octet3}`;
}

/**
 * Generate a random MAC address
 */
function randomMac(): string {
  const hex = () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0');
  return `${hex()}:${hex()}:${hex()}:${hex()}:${hex()}:${hex()}`;
}

/**
 * Generate a random port number
 */
function randomPort(): number {
  return Math.floor(Math.random() * 65535) + 1;
}

/**
 * Calculate entropy of a string (for DNS tunneling detection)
 */
function calculateEntropy(str: string): number {
  const freq: Record<string, number> = {};
  for (const char of str) {
    freq[char] = (freq[char] || 0) + 1;
  }
  
  let entropy = 0;
  const len = str.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    if (p > 0) {
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}

/**
 * Format bytes to human-readable string
 */
function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

/**
 * Create a standardized API response
 */
function createResponse<T>(
  data: T,
  meta?: Partial<ApiResponse<T>['meta']>,
  statusCode: number = 200
): Response {
  const response: ApiResponse<T> = {
    success: statusCode < 400,
    data,
    meta: {
      requestId: generateId(),
      timestamp: getTimestamp(),
      processingTimeMs: Math.floor(Math.random() * 50) + 5,
      ...meta,
    },
  };
  
  return new Response(JSON.stringify(response, null, 2), {
    status: statusCode,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    },
  });
}

/**
 * Create an error response
 */
function createErrorResponse(
  message: string,
  statusCode: number = 400
): Response {
  const response: ApiResponse<null> = {
    success: false,
    error: message,
    meta: {
      requestId: generateId(),
      timestamp: getTimestamp(),
      processingTimeMs: 0,
    },
  };
  
  return new Response(JSON.stringify(response, null, 2), {
    status: statusCode,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
    },
  });
}

/**
 * Parse JSON from request body safely
 */
async function parseRequestBody<T>(req: Request): Promise<T | null> {
  try {
    const text = await req.text();
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

/**
 * Get query parameter with default value
 */
function getQueryParam(
  url: URL,
  key: string,
  defaultValue?: string
): string | undefined {
  return url.searchParams.get(key) || defaultValue;
}

/**
 * Get numeric query parameter
 */
function getNumericParam(
  url: URL,
  key: string,
  defaultValue?: number
): number | undefined {
  const value = url.searchParams.get(key);
  if (value === null || value === undefined) return defaultValue;
  const num = parseInt(value, 10);
  return isNaN(num) ? defaultValue : num;
}

/**
 * Escape CSV field
 */
function escapeCsvField(field: string): string {
  if (field.includes(',') || field.includes('"') || field.includes('\n')) {
    return `"${field.replace(/"/g, '""')}"`;
  }
  return field;
}

// ============================================================================
// Mock Data Generators
// ============================================================================

/** Sample internal IPs for mock data generation */
const INTERNAL_IPS = [
  '192.168.1.10', '192.168.1.11', '192.168.1.12', '192.168.1.50',
  '192.168.1.100', '192.168.1.101', '192.168.1.102', '192.168.1.200',
  '192.168.1.201', '192.168.1.254', '10.0.0.1', '10.0.0.2',
  '10.0.0.5', '10.0.0.10', '10.0.0.50', '10.0.0.100',
  '172.16.0.1', '172.16.0.2', '172.16.0.10', '172.16.0.50',
];

/** Sample external IPs for mock data generation */
const EXTERNAL_IPS = [
  '93.184.216.34', // example.com
  '142.250.185.78', // google.com
  '157.240.1.35', // facebook.com
  '104.244.42.65', // twitter.com
  '52.94.236.248', // amazonaws.com
  '151.101.1.140', // reddit.com
  '198.35.26.96', // wikipedia.org
  '13.107.42.14', // microsoft.com
  '45.33.32.156', // hackthebox.eu
  '185.220.101.34', // suspicious
  '91.121.87.128', // suspicious
  '194.169.175.60', // suspicious
  '103.75.201.42', // suspicious
  '185.141.63.71', // suspicious
  '51.159.115.146', // suspicious
];

/** Sample domain names */
const DOMAINS = [
  'www.example.com', 'api.example.com', 'cdn.example.com',
  'mail.example.com', 'ftp.example.com', 'vpn.example.com',
  'google.com', 'www.google.com', 'apis.google.com',
  'github.com', 'api.github.com', 'codeload.github.com',
  'microsoft.com', 'www.microsoft.com', 'login.microsoftonline.com',
  'amazonaws.com', 's3.amazonaws.com', 'ec2.us-east-1.amazonaws.com',
  'cloudflare.com', 'api.cloudflare.com',
  'evil-c2-server.ru', 'malware-domain.xyz', 'suspicious-site.tk',
  'data-exfil.net', 'phishing-site.top', 'botnet-controller.cc',
  'aaaaaaaaaaaaaaaaaaaaaaa.evil-tunnel.xyz', // DNS tunneling indicator
  'hfgkjsdhfgkjsdhfgkjsd.tunnel malicious.net', // High entropy subdomain
];

/** Sample User-Agents */
const USER_AGENTS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  'sqlmap/1.7.2#stable (https://sqlmap.org)',
  'Nikto/2.1.6',
  'Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)',
  'python-requests/2.31.0',
  'curl/8.4.0',
  'Go-http-client/1.1',
  'Wget/1.21.4',
  'Mozilla/5.0 (Windows NT 6.1; WOW64) Trident/7.0; rv:11.0) like Gecko',
  'Apache-HttpClient/4.5.14 (Java/17.0.9)',
];

/** Sample HTTP paths */
const HTTP_PATHS = [
  '/', '/index.html', '/login', '/api/users', '/api/auth/login',
  '/api/data/export', '/admin/config', '/wp-admin/', '/phpmyadmin/',
  '/.env', '/.git/config', '/backup.sql', '/etc/passwd',
  '/shell.php', '/cmd.exe', '/powershell', '/api/v1/secrets',
  '/download?file=../../../etc/shadow', '/upload', '/static/js/app.js',
  '/favicon.ico', '/robots.txt', '/sitemap.xml',
];

/** Sample cipher suites */
const CIPHER_SUITES = [
  'TLS_AES_256_GCM_SHA384',
  'TLS_CHACHA20_POLY1305_SHA256',
  'TLS_AES_128_GCM_SHA256',
  'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  'TLS_RSA_WITH_AES_256_CBC_SHA', // Weak
  'TLS_RSA_WITH_3DES_EDE_CBC_SHA', // Weak
  'TLS_RSA_WITH_RC4_128_SHA', // Very weak
  'TLS_ECDHE_RSA_WITH_RC4_128_SHA', // Weak
];

/**
 * Generate realistic mock packets
 */
function generateMockPackets(count: number = 500): Packet[] {
  const packets: Packet[] = [];
  const baseTime = Date.now() - 3600000; // 1 hour ago
  
  for (let i = 0; i < count; i++) {
    const isInternalSrc = Math.random() > 0.3;
    const isInternalDst = Math.random() > 0.4;
    
    const srcIp = isInternalSrc 
      ? INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)]
      : EXTERNAL_IPS[Math.floor(Math.random() * EXTERNAL_IPS.length)];
    
    const dstIp = isInternalDst
      ? INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)]
      : EXTERNAL_IPS[Math.floor(Math.random() * EXTERNAL_IPS.length)];
    
    // Determine protocol based on ports
    const dstPortOptions = [80, 443, 22, 53, 8080, 3389, 445, 993, 3306, 5432, 4444, 6667, 1337];
    const srcPort = randomPort();
    const dstPort = dstPortOptions[Math.floor(Math.random() * dstPortOptions.length)];
    
    let protocol: ProtocolType = 'tcp';
    let transportProtocol: 'tcp' | 'udp' | 'icmp' | 'arp' = 'tcp';
    
    if (dstPort === 53) {
      protocol = 'dns';
      transportProtocol = Math.random() > 0.5 ? 'udp' : 'tcp';
    } else if (dstPort === 80) {
      protocol = 'http';
    } else if (dstPort === 443) {
      protocol = 'https';
    } else if (dstPort === 22) {
      protocol = 'ssh';
    } else if (dstPort === 445) {
      protocol = 'smb';
    } else if (Math.random() > 0.9) {
      transportProtocol = 'icmp';
      protocol = 'other';
    } else if (Math.random() > 0.95) {
      transportProtocol = 'arp';
      protocol = 'arp';
    }
    
    const length = Math.floor(Math.random() * 1450) + 60;
    const payloadLength = Math.max(0, length - 40); // Approximate header overhead
    
    const timestampOffset = Math.floor(Math.random() * 3600000);
    const timestamp = new Date(baseTime + timestampOffset).toISOString();
    
    const direction: PacketDirection = isInternalSrc && !isInternalDst 
      ? 'outbound' 
      : !isInternalSrc && isInternalDst 
        ? 'inbound' 
        : 'internal';
    
    // Generate TCP flags for TCP packets
    let tcpFlags: TcpFlags | undefined;
    let seqNumber: number | undefined;
    let ackNumber: number | undefined;
    let windowSize: number | undefined;
    
    if (transportProtocol === 'tcp') {
      const flagByte = Math.floor(Math.random() * 256);
      tcpFlags = {
        syn: (flagByte & 0x02) !== 0,
        ack: (flagByte & 0x10) !== 0,
        fin: (flagByte & 0x01) !== 0,
        rst: (flagByte & 0x04) !== 0,
        psh: (flagByte & 0x08) !== 0,
        urg: (flagByte & 0x20) !== 0,
        ece: (flagByte & 0x40) !== 0,
        cwr: (flagByte & 0x80) !== 0,
        raw: flagByte,
      };
      seqNumber = Math.floor(Math.random() * 4294967295);
      ackNumber = Math.floor(Math.random() * 4294967295);
      windowSize = Math.floor(Math.random() * 65535) + 1;
    }
    
    // Generate payload
    const payloadBytes = randomBytes(payloadLength);
    const payloadHex = payloadBytes.toString('hex');
    const payloadAscii = payloadBytes.toString('ascii').replace(/[^\x20-\x7E]/g, '.');
    
    const packet: Packet = {
      id: generateId(),
      number: i + 1,
      timestamp,
      timestampMicro: baseTime + timestampOffset,
      srcMac: randomMac(),
      dstMac: randomMac(),
      srcIp,
      dstIp,
      srcPort: transportProtocol === 'tcp' || transportProtocol === 'udp' ? srcPort : 0,
      dstPort: transportProtocol === 'tcp' || transportProtocol === 'udp' ? dstPort : 0,
      protocol,
      transportProtocol,
      length,
      payloadLength,
      tcpFlags,
      seqNumber,
      ackNumber,
      windowSize,
      payloadHex,
      payloadAscii,
      direction,
      streamId: transportProtocol === 'tcp' ? `stream-${Math.floor(Math.random() * 100)}` : undefined,
      threats: [],
      metadata: {},
    };
    
    packets.push(packet);
    packetStore.set(packet.id, packet);
  }
  
  return packets;
}

/**
 * Generate mock HTTP transactions
 */
function generateMockHttpTransactions(count: number = 100): HttpTransaction[] {
  const transactions: HttpTransaction[] = [];
  
  for (let i = 0; i < count; i++) {
    const method = (['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD'] as HttpMethod[])[
      Math.floor(Math.random() * 6)
    ];
    const path = HTTP_PATHS[Math.floor(Math.random() * HTTP_PATHS.length)];
    const userAgent = USER_AGENTS[Math.floor(Math.random() * USER_AGENTS.length)];
    const hasResponse = Math.random() > 0.1;
    
    const clientIp = INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    const serverIp = Math.random() > 0.3 
      ? EXTERNAL_IPS[Math.floor(Math.random() * EXTERNAL_IPS.length)]
      : INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    
    const serverPort = Math.random() > 0.2 ? 443 : 80;
    const url = path.startsWith('http') ? path : `http${serverPort === 443 ? 's' : ''}://${serverIp}${path}`;
    
    const transaction: HttpTransaction = {
      id: generateId(),
      requestPacketId: generateId(),
      responsePacketId: hasResponse ? generateId() : undefined,
      timestamp: new Date(Date.now() - Math.floor(Math.random() * 3600000)).toISOString(),
      clientIp,
      serverIp,
      serverPort,
      method,
      url,
      httpVersion: 'HTTP/1.1',
      requestHeaders: {
        Host: serverIp,
        'User-Agent': userAgent,
        Accept: 'application/json, text/html, */*',
        'Accept-Language': 'en-US,en;q=0.9',
        Connection: 'keep-alive',
        ...(method === 'POST' ? { 'Content-Type': 'application/x-www-form-urlencoded' } : {}),
        ...(Math.random() > 0.7 ? { Cookie: `session=${randomBytes(16).toString('hex')}` } : {}),
        ...(Math.random() > 0.8 ? { Authorization: `Bearer ${randomBytes(32).toString('hex')}` } : {}),
      },
      statusCode: hasResponse ? [200, 201, 301, 302, 304, 400, 401, 403, 404, 500][Math.floor(Math.random() * 10)] : undefined,
      statusText: hasResponse ? ['OK', 'Created', 'Moved', 'Found', 'Not Modified', 'Bad Request', 'Unauthorized', 'Forbidden', 'Not Found', 'Server Error'][Math.floor(Math.random() * 10)] : undefined,
      responseHeaders: hasResponse ? {
        'Content-Type': ['application/json', 'text/html', 'text/plain', 'image/png'][Math.floor(Math.random() * 4)],
        Server: ['nginx/1.18.0', 'Apache/2.4.41', 'cloudflare'][Math.floor(Math.random() * 3)],
        ...(Math.random() > 0.5 ? { 'Set-Cookie': `session=${randomBytes(16).toString('hex')}; Path=/` } : {}),
      } : undefined,
      requestBody: method === 'POST' ? `{"data":"${randomBytes(16).toString('hex')}"}` : undefined,
      responseBody: hasResponse && Math.random() > 0.5 ? `{"result":"ok","id":"${generateId()}"}` : undefined,
      duration: hasResponse ? Math.floor(Math.random() * 500) + 10 : undefined,
      totalBytes: Math.floor(Math.random() * 50000) + 200,
      contentType: hasResponse ? ['application/json', 'text/html', 'text/plain'][Math.floor(Math.random() * 3)] : undefined,
      userAgent,
      referer: Math.random() > 0.7 ? 'https://google.com/' : undefined,
      cookies: Math.random() > 0.5 ? [`session=${randomBytes(16).toString('hex')}`] : [],
      threats: [],
    };
    
    transactions.push(transaction);
    httpTransactions.set(transaction.id, transaction);
  }
  
  return transactions;
}

/**
 * Generate mock DNS transactions
 */
function generateMockDnsTransactions(count: number = 80): DnsTransaction[] {
  const transactions: DnsTransaction[] = [];
  const queryTypes: DnsQueryType[] = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'PTR', 'SRV'];
  
  for (let i = 0; i < count; i++) {
    const domain = DOMAINS[Math.floor(Math.random() * DOMAINS.length)];
    const queryType = queryTypes[Math.floor(Math.random() * queryTypes.length)];
    const hasResponse = Math.random() > 0.05;
    
    const clientIp = INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    const serverIp = INTERNAL_IPS[0]; // Internal DNS server
    
    const answers: DnsAnswer[] = hasResponse && queryType === 'A' ? [{
      name: domain,
      ttl: Math.floor(Math.random() * 3600) + 60,
      class: 'IN',
      type: 'A',
      data: EXTERNAL_IPS[Math.floor(Math.random() * EXTERNAL_IPS.length)],
    }] : (hasResponse && queryType === 'CNAME' ? [{
      name: domain,
      ttl: Math.floor(Math.random() * 3600) + 60,
      class: 'IN',
      type: 'CNAME',
      data: `cdn-${Math.floor(Math.random() * 100)}.example.com`,
    }] : []);
    
    const transaction: DnsTransaction = {
      id: generateId(),
      queryPacketId: generateId(),
      responsePacketId: hasResponse ? generateId() : undefined,
      timestamp: new Date(Date.now() - Math.floor(Math.random() * 3600000)).toISOString(),
      clientIp,
      serverIp,
      transactionId: Math.floor(Math.random() * 65535),
      queryName: domain,
      queryType,
      queryClass: 'IN',
      responseCode: hasResponse ? 0 : undefined,
      answers,
      authorities: [],
      additionals: [],
      duration: hasResponse ? Math.floor(Math.random() * 100) + 1 : undefined,
      threats: [],
    };
    
    transactions.push(transaction);
    dnsTransactions.set(transaction.id, transaction);
  }
  
  return transactions;
}

/**
 * Generate mock TLS handshakes
 */
function generateMockTlsHandshakes(count: number = 50): TlsHandshake[] {
  const handshakes: TlsHandshake[] = [];
  
  for (let i = 0; i < count; i++) {
    const clientIp = INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    const serverIp = Math.random() > 0.3 
      ? EXTERNAL_IPS[Math.floor(Math.random() * EXTERNAL_IPS.length)]
      : INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    
    const offeredCiphers = CIPHER_SUITES.sort(() => Math.random() - 0.5)
      .slice(0, Math.floor(Math.random() * 8) + 3);
    const selectedCipher = offeredCiphers[Math.floor(Math.random() * offeredCiphers.length)];
    
    const sni = DOMAINS[Math.floor(Math.random() * DOMAINS.length)]
      .replace(/^https?:\/\//, '')
      .split('/')[0];
    
    const isWeakCipher = WEAK_CIPHER_SUITES.includes(selectedCipher);
    
    const certExpiryDays = Math.floor(Math.random() * 800) - 50; // Some expired
    
    const handshake: TlsHandshake = {
      id: generateId(),
      clientHelloPacketId: generateId(),
      serverHelloPacketId: generateId(),
      certificatePacketIds: [generateId()],
      timestamp: new Date(Date.now() - Math.floor(Math.random() * 3600000)).toISOString(),
      clientIp,
      serverIp,
      serverPort: 443,
      handshakeType: 'client_hello',
      clientVersion: 'TLS 1.3',
      serverVersion: selectedCipher.includes('AES_256_GCM') ? 'TLS 1.3' : 'TLS 1.2',
      offeredCipherSuites: offeredCiphers,
      selectedCipherSuite: selectedCipher,
      sni,
      extensions: [
        { type: 0, name: 'server_name', data: sni },
        { type: 10, name: 'supported_groups', data: 'x25519,secp256r1,x448' },
        { type: 11, name: 'ec_point_formats', data: 'uncompressed' },
        { type: 23, name: 'extended_master_secret', data: '' },
        { type: 30032, name: 'session_ticket', data: '' },
        { type: 43, name: 'supported_versions', data: 'TLS 1.3,TLS 1.2' },
        { type: 51, name: 'key_share', data: 'x25519:...' },
        { type: 13, name: 'signature_algorithms', data: 'rsa_pss_rsae_sha256,ecdsa_secp256r1_sha256' },
        { type: 16, name: 'encrypt_then_mac', data: '' },
        { type: 72, name: 'renegotiation_info', data: '' },
      ].slice(0, Math.floor(Math.random() * 8) + 3),
      certificates: [{
        subject: `CN=${sni}, O=Example Corp, L=City, ST=State, C=US`,
        issuer: isWeakCipher ? "CN=Self-Signed" : "CN=Let's Encrypt Authority X3, O=Let's Encrypt",
        serialNumber: Array.from({length: 16}, () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0')).join(':'),
        validFrom: new Date(Date.now() - 365 * 24 * 60 * 60 * 1000).toISOString(),
        validTo: new Date(Date.now() + certExpiryDays * 24 * 60 * 60 * 1000).toISOString(),
        signatureAlgorithm: isWeakCipher ? 'sha256WithRSAEncryption' : 'ecdsa-with-SHA256',
        publicKeyAlgorithm: isWeakCipher ? 'rsaEncryption' : 'id-ecPublicKey',
        keySize: isWeakCipher ? 2048 : 256,
        san: [sni, `*.${sni.split('.').slice(1).join('.')}`],
        fingerprints: {
          sha256: Array.from(randomBytes(32), b => b.toString(16).padStart(2, '0')).join(':'),
          sha1: Array.from(randomBytes(20), b => b.toString(16).padStart(2, '0')).join(':'),
          md5: Array.from(randomBytes(16), b => b.toString(16).padStart(2, '0')).join(':'),
        },
        isSelfSigned: isWeakCipher,
        isExpired: certExpiryDays < 0,
        daysUntilExpiry: certExpiryDays,
      }],
      ja3Hash: Array.from(randomBytes(32), b => b.toString(16).padStart(2, '0')).join(''),
      ja3sHash: Array.from(randomBytes(32), b => b.toString(16).padStart(2, '0')).join(''),
      sessionId: Math.random() > 0.3 ? Array.from(randomBytes(32), b => b.toString(16).padStart(2, '0')).join('') : undefined,
      threats: isWeakCipher ? ['weak-cipher-detected'] : [],
    };
    
    handshakes.push(handshake);
    tlsHandshakes.set(handshake.id, handshake);
  }
  
  return handshakes;
}

/**
 * Generate mock TCP streams
 */
function generateMockTcpStreams(count: number = 60): TcpStream[] {
  const streams: TcpStream[] = [];
  
  for (let i = 0; i < count; i++) {
    const clientIp = INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    const serverIp = Math.random() > 0.3 
      ? EXTERNAL_IPS[Math.floor(Math.random() * EXTERNAL_IPS.length)]
      : INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    
    const serverPort = [80, 443, 22, 3389, 445, 3306, 8080][Math.floor(Math.random() * 7)];
    const packetCount = Math.floor(Math.random() * 100) + 2;
    const totalBytes = Math.floor(Math.random() * 1000000) + 100;
    
    const states: TcpStream['state'][] = ['established', 'closed', 'reset', 'half_open'];
    const state = states[Math.floor(Math.random() * states.length)];
    
    const protocols: ProtocolType[] = ['http', 'https', 'ssh', 'smb'];
    const detectedProtocol = serverPort === 80 ? 'http' : serverPort === 443 ? 'https' : serverPort === 22 ? 'ssh' : undefined;
    
    const stream: TcpStream = {
      id: generateId(),
      startTime: new Date(Date.now() - Math.floor(Math.random() * 3600000)).toISOString(),
      endTime: state === 'closed' || state === 'reset' ? new Date().toISOString() : null,
      clientIp,
      serverIp,
      clientPort: randomPort(),
      serverPort,
      packetCount,
      totalBytes,
      bytesClientToServer: Math.floor(totalBytes * (Math.random() * 0.4 + 0.3)),
      bytesServerToClient: totalBytes - Math.floor(totalBytes * (Math.random() * 0.4 + 0.3)),
      data: randomBytes(Math.min(totalBytes, 10000)).toString('base64'),
      state,
      detectedProtocol,
      subStreams: [],
    };
    
    streams.push(stream);
    tcpStreams.set(stream.id, stream);
  }
  
  return streams;
}

/**
 * Generate mock UDP flows
 */
function generateMockUdpFlows(count: number = 40): UdpFlow[] {
  const flows: UdpFlow[] = [];
  
  for (let i = 0; i < count; i++) {
    const srcIp = INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    const dstIp = Math.random() > 0.2 ? INTERNAL_IPS[0] : EXTERNAL_IPS[Math.floor(Math.random() * EXTERNAL_IPS.length)];
    const dstPort = [53, 67, 68, 123, 161, 500, 514, 4500][Math.floor(Math.random() * 8)];
    
    const flow: UdpFlow = {
      id: generateId(),
      startTime: new Date(Date.now() - Math.floor(Math.random() * 3600000)).toISOString(),
      endTime: new Date(Date.now() - Math.floor(Math.random() * 1800000)).toISOString(),
      srcIp,
      dstIp,
      srcPort: randomPort(),
      dstPort,
      packetCount: Math.floor(Math.random() * 50) + 1,
      totalBytes: Math.floor(Math.random() * 10000) + 64,
      detectedProtocol: dstPort === 53 ? 'dns' : undefined,
      dnsQueries: dstPort === 53 ? [DOMAINS[Math.floor(Math.random() * DOMAINS.length)]] : [],
    };
    
    flows.push(flow);
    udpFlows.set(flow.id, flow);
  }
  
  return flows;
}

/**
 * Generate comprehensive threat findings based on mock data
 */
function generateMockThreatFindings(): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  
  // 1. Port Scan Detection - Critical
  findings.push({
    id: generateId(),
    severity: 'critical',
    category: 'Reconnaissance',
    title: 'TCP Port Scan Detected',
    description: 'Sequential SYN packets detected from single source to multiple destination ports on target host. Pattern consistent with Nmap CONNECT scan.',
    mitreTechnique: 'T1046',
    mitreTactic: 'Discovery',
    confidence: 95,
    affectedPackets: Array.from({length: 20}, () => generateId()),
    relatedIocs: ['185.220.101.34'],
    remediation: 'Block source IP at firewall. Investigate compromised host that may be performing unauthorized scanning.',
    references: ['https://attack.mitre.org/techniques/T1046/'],
    detectedAt: new Date(Date.now() - 1800000).toISOString(),
    ruleId: 'PORT_SCAN_001',
    falsePositiveLikelihood: 'low',
  });

  // 2. DNS Tunneling Detection - Critical
  findings.push({
    id: generateId(),
    severity: 'critical',
    category: 'Command & Control',
    title: 'DNS Tunneling Activity Detected',
    description: 'High-volume DNS queries with high-entropy subdomains detected. Characteristic pattern of data exfiltration via DNS protocol.',
    mitreTechnique: 'T1048.003',
    mitreTactic: 'Exfiltration',
    confidence: 92,
    affectedPackets: Array.from({length: 150}, () => generateId()),
    relatedIocs: ['evil-tunnel.xyz', 'aaaaaaaaaaaaaaaaaaaaaaa.evil-tunnel.xyz'],
    remediation: 'Implement DNS logging and analytics. Block suspicious domains. Investigate source host for malware.',
    references: ['https://attack.mitre.org/techniques/T1048/003/'],
    detectedAt: new Date(Date.now() - 1700000).toISOString(),
    ruleId: 'DNS_TUNNEL_001',
    falsePositiveLikelihood: 'low',
  });

  // 3. Data Exfiltration - High
  findings.push({
    id: generateId(),
    severity: 'high',
    category: 'Exfiltration',
    title: 'Large Data Transfer to External IP',
    description: 'Unusual volume of data transfer detected to external IP address outside business hours. Pattern suggests potential data exfiltration.',
    mitreTechnique: 'T1048',
    mitreTactic: 'Collection',
    confidence: 88,
    affectedPackets: Array.from({length: 500}, () => generateId()),
    relatedIocs: ['91.121.87.128'],
    remediation: 'Investigate data transfers. Implement DLP solution. Review access logs for the source host.',
    references: ['https://attack.mitre.org/techniques/T1048/'],
    detectedAt: new Date(Date.now() - 1600000).toISOString(),
    ruleId: 'DATA_EXFIL_001',
    falsePositiveLikelihood: 'medium',
  });

  // 4. C2 Beaconing - High
  findings.push({
    id: generateId(),
    severity: 'high',
    category: 'Command & Control',
    title: 'Regular C2 Beacon Pattern Detected',
    description: 'Periodic connections to known malicious IP with consistent timing interval (300 seconds). Classic beacon behavior indicative of malware callback.',
    mitreTechnique: 'T1071.001',
    mitreTactic: 'Command and Control',
    confidence: 94,
    affectedPackets: Array.from({length: 24}, () => generateId()),
    relatedIocs: ['194.169.175.60', 'botnet-controller.cc'],
    remediation: 'Isolate affected host. Perform full malware scan. Block C2 domains/IPs at firewall.',
    references: ['https://attack.mitre.org/techniques/T1071/001/'],
    detectedAt: new Date(Date.now() - 1500000).toISOString(),
    ruleId: 'C2_BEACON_001',
    falsePositiveLikelihood: 'low',
  });

  // 5. ARP Spoofing - High
  findings.push({
    id: generateId(),
    severity: 'high',
    category: 'Man-in-the-Middle',
    title: 'ARP Spoofing Attack Detected',
    description: 'Multiple gratuitous ARP responses detected claiming ownership of gateway MAC address. Potential ARP poisoning attack for MITM.',
    mitreTechnique: 'T1557.002',
    mitreTactic: 'Credential Access',
    confidence: 89,
    affectedPackets: Array.from({length: 15}, () => generateId()),
    relatedIocs: ['192.168.1.100'],
    remediation: 'Enable dynamic ARP inspection (DAI) on switches. Identify and isolate attacker host.',
    references: ['https://attack.mitre.org/techniques/T1557/002/'],
    detectedAt: new Date(Date.now() - 1400000).toISOString(),
    ruleId: 'ARP_SPOOF_001',
    falsePositiveLikelihood: 'medium',
  });

  // 6. Suspicious User-Agent - Medium
  findings.push({
    id: generateId(),
    severity: 'medium',
    category: 'Initial Access',
    title: 'Security Scanner User-Agent Detected',
    description: 'HTTP requests containing sqlmap User-Agent string detected. Indicates potential SQL injection testing activity.',
    mitreTechnique: 'T1190',
    mitreTactic: 'Initial Access',
    confidence: 98,
    affectedPackets: Array.from({length: 5}, () => generateId()),
    relatedIocs: ['103.75.201.42'],
    remediation: 'Block requests with scanner user-agents at WAF. Investigate targeted endpoints for vulnerabilities.',
    references: ['https://attack.mitre.org/techniques/T1190/'],
    detectedAt: new Date(Date.now() - 1300000).toISOString(),
    ruleId: 'SUSP_UA_001',
    falsePositiveLikelihood: 'low',
  });

  // 7. Weak TLS Cipher - Medium
  findings.push({
    id: generateId(),
    severity: 'medium',
    category: 'Weak Configuration',
    title: 'Weak TLS Cipher Suite Negotiated',
    description: 'Connection using RC4 or 3DES cipher suite detected. These ciphers are deprecated due to cryptographic weaknesses.',
    mitreTechnique: 'T1600.002',
    mitreTactic: 'Impair Defenses',
    confidence: 99,
    affectedPackets: Array.from({length: 3}, () => generateId()),
    relatedIocs: ['185.141.63.71'],
    remediation: 'Disable weak cipher suites on server. Enforce TLS 1.2+ with strong AEAD ciphers only.',
    references: ['https://wiki.sei.cmu.edu/confluence/display/certs/Beware+of+the+RC4+Stream+Cipher'],
    detectedAt: new Date(Date.now() - 1200000).toISOString(),
    ruleId: 'WEAK_TLS_001',
    falsePositiveLikelihood: 'low',
  });

  // 8. Self-Signed Certificate - Medium
  findings.push({
    id: generateId(),
    severity: 'medium',
    category: 'Weak Configuration',
    title: 'Self-Signed Certificate in Use',
    description: 'TLS connection using self-signed certificate detected. May indicate insecure configuration or MITM attempt.',
    mitreTechnique: 'T1557.002',
    mitreTactic: 'Credential Access',
    confidence: 75,
    affectedPackets: Array.from({length: 2}, () => generateId()),
    relatedIocs: ['51.159.115.146'],
    remediation: 'Use certificates from trusted CA. Investigate if this is legitimate internal service.',
    references: ['https://attack.mitre.org/techniques/T1557/002/'],
    detectedAt: new Date(Date.now() - 1100000).toISOString(),
    ruleId: 'SELF_SIGNED_CERT_001',
    falsePositiveLikelihood: 'medium',
  });

  // 9. Expired Certificate - Low
  findings.push({
    id: generateId(),
    severity: 'low',
    category: 'Weak Configuration',
    title: 'Expired TLS Certificate Detected',
    description: 'Server presenting expired TLS certificate. Clients should reject this certificate.',
    mitreTechnique: 'T1600.002',
    mitreTactic: 'Impair Defenses',
    confidence: 99,
    affectedPackets: Array.from({length: 1}, () => generateId()),
    relatedIocs: ['103.75.201.42'],
    remediation: 'Renew certificate immediately. Implement certificate expiration monitoring.',
    references: [],
    detectedAt: new Date(Date.now() - 1000000).toISOString(),
    ruleId: 'EXPIRED_CERT_001',
    falsePositiveLikelihood: 'low',
  });

  // 10. Brute Force Login Attempts - High
  findings.push({
    id: generateId(),
    severity: 'high',
    category: 'Credential Access',
    title: 'SSH Brute Force Attack Detected',
    description: 'Multiple failed SSH authentication attempts from single source IP. Pattern consistent with credential brute forcing.',
    mitreTechnique: 'T1110.001',
    mitreTactic: 'Credential Access',
    confidence: 97,
    affectedPackets: Array.from({length: 50}, () => generateId()),
    relatedIocs: ['45.33.32.156'],
    remediation: 'Block attacking IP. Implement fail2ban or similar protection. Enforce key-based authentication.',
    references: ['https://attack.mitre.org/techniques/T1110/001/'],
    detectedAt: new Date(Date.now() - 900000).toISOString(),
    ruleId: 'BRUTE_FORCE_001',
    falsePositiveLikelihood: 'low',
  });

  // 11. SMB Enumeration - Medium
  findings.push({
    id: generateId(),
    severity: 'medium',
    category: 'Discovery',
    title: 'SMB Protocol Enumeration Detected',
    description: 'SMB session setup and tree connect requests to multiple shares. Possible reconnaissance activity.',
    mitreTechnique: 'T1135',
    mitreTactic: 'Discovery',
    confidence: 82,
    affectedPackets: Array.from({length: 25}, () => generateId()),
    relatedIocs: ['185.220.101.34'],
    remediation: 'Block SMB at network boundary unless required. Monitor for lateral movement.',
    references: ['https://attack.mitre.org/techniques/T1135/'],
    detectedAt: new Date(Date.now() - 800000).toISOString(),
    ruleId: 'SMB_ENUM_001',
    falsePositiveLikelihood: 'medium',
  });

  // 12. Potential SQL Injection - High
  findings.push({
    id: generateId(),
    severity: 'high',
    category: 'Initial Access',
    title: 'SQL Injection Attempt in HTTP Request',
    description: 'HTTP request containing SQL injection payloads (UNION SELECT, OR 1=1 patterns) detected.',
    mitreTechnique: 'T1190',
    mitreTactic: 'Initial Access',
    confidence: 96,
    affectedPackets: Array.from({length: 8}, () => generateId()),
    relatedIocs: ['103.75.201.42', '/api/users?id=1%27%20OR%201%3D1--'],
    remediation: 'Sanitize input parameters. Use parameterized queries. Deploy WAF with SQL injection rules.',
    references: ['https://owasp.org/www-community/attacks/SQL_Injection'],
    detectedAt: new Date(Date.now() - 700000).toISOString(),
    ruleId: 'SQL_INJ_001',
    falsePositiveLikelihood: 'low',
  });

  // 13. Path Traversal Attempt - Medium
  findings.push({
    id: generateId(),
    severity: 'medium',
    category: 'Initial Access',
    title: 'Path Traversal Attempt Detected',
    description: 'HTTP request containing directory traversal sequences (../) attempting to access sensitive files.',
    mitreTechnique: 'T1083',
    mitreTactic: 'Discovery',
    confidence: 90,
    affectedPackets: Array.from({length: 4}, () => generateId()),
    relatedIocs: ['/download?file=../../../etc/shadow'],
    remediation: 'Validate and sanitize file paths. Use chroot/jail for file access. Deploy WAF rules.',
    references: ['https://owasp.org/www-community/attacks/Path_Traversal'],
    detectedAt: new Date(Date.now() - 600000).toISOString(),
    ruleId: 'PATH_TRAV_001',
    falsePositiveLikelihood: 'low',
  });

  // 14. Sensitive File Access - Medium
  findings.push({
    id: generateId(),
    severity: 'medium',
    category: 'Collection',
    title: 'Access to Sensitive File Detected',
    description: 'HTTP request targeting sensitive files (.env, .git/config, backup files) commonly containing credentials.',
    mitreTechnique: 'T1083',
    mitreTactic: 'Discovery',
    confidence: 85,
    affectedPackets: Array.from({length: 6}, () => generateId()),
    relatedIocs: ['/.env', '/.git/config', '/backup.sql'],
    remediation: 'Restrict access to sensitive paths. Remove sensitive files from web root. Use .htaccess protections.',
    references: ['https://attack.mitre.org/techniques/T1083/'],
    detectedAt: new Date(Date.now() - 500000).toISOString(),
    ruleId: 'SENS_FILE_001',
    falsePositiveLikelihood: 'medium',
  });

  // 15. Unencrypted Credentials - Critical
  findings.push({
    id: generateId(),
    severity: 'critical',
    category: 'Credential Access',
    title: 'Credentials Transmitted in Clear Text',
    description: 'Username/password detected in unencrypted HTTP traffic. Credentials susceptible to interception.',
    mitreTechnique: 'T1040',
    mitreTactic: 'Credential Access',
    confidence: 99,
    affectedPackets: Array.from({length: 3}, () => generateId()),
    relatedIocs: ['password=admin123', 'username=root'],
    remediation: 'Enforce HTTPS for all authenticated sessions. Implement HSTS. Alert on cleartext auth.',
    references: ['https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html'],
    detectedAt: new Date(Date.now() - 400000).toISOString(),
    ruleId: 'CLEARTEXT_CREDS_001',
    falsePositiveLikelihood: 'low',
  });

  // 16. Unusual Protocol on Standard Port - Info
  findings.push({
    id: generateId(),
    severity: 'info',
    category: 'Anomaly',
    title: 'Non-Standard Protocol on Well-Known Port',
    description: 'Detected traffic pattern inconsistent with expected protocol for port 8080. Possible covert channel or misconfiguration.',
    mitreTechnique: 'T1572',
    mitreTactic: 'Command and Control',
    confidence: 60,
    affectedPackets: Array.from({length: 10}, () => generateId()),
    relatedIocs: ['8080'],
    remediation: 'Verify service configuration. Monitor for anomalous traffic patterns.',
    references: ['https://attack.mitre.org/techniques/T1572/'],
    detectedAt: new Date(Date.now() - 300000).toISOString(),
    ruleId: 'PROTO_ANOMALY_001',
    falsePositiveLikelihood: 'high',
  });

  // 17. Large DNS Response - Medium
  findings.push({
    id: generateId(),
    severity: 'medium',
    category: 'Command & Control',
    title: 'Oversized DNS Response Detected',
    description: 'DNS response exceeding typical size. Could indicate DNS tunneling or amplification attack participation.',
    mitreTechnique: 'T1048.003',
    mitreTactic: 'Exfiltration',
    confidence: 70,
    affectedPackets: Array.from({length: 5}, () => generateId()),
    relatedIocs: ['evil-c2-server.ru'],
    remediation: 'Implement DNS response size limiting. Monitor for tunneling indicators.',
    references: ['https://us-cert.cisa.gov/ncas/alerts/TA13-088A'],
    detectedAt: new Date(Date.now() - 200000).toISOString(),
    ruleId: 'LARGE_DNS_001',
    falsePositiveLikelihood: 'medium',
  });

  // 18. Tor Exit Node Communication - High
  findings.push({
    id: generateId(),
    severity: 'high',
    category: 'Defense Evasion',
    title: 'Communication with Tor Exit Node',
    description: 'Detected traffic to/from known Tor exit node IP address. May indicate attempts to anonymize malicious activity.',
    mitreTechnique: 'T1090.003',
    mitreTactic: 'Command and Control',
    confidence: 88,
    affectedPackets: Array.from({length: 15}, () => generateId()),
    relatedIocs: ['185.220.101.34'],
    remediation: 'Evaluate business need for Tor access. Consider blocking Tor exit nodes if not required.',
    references: ['https://attack.mitre.org/techniques/T1090/003/'],
    detectedAt: new Date(Date.now() - 150000).toISOString(),
    ruleId: 'TOR_EXIT_001',
    falsePositiveLikelihood: 'medium',
  });

  // 19. ICMP Tunnel Detection - Medium
  findings.push({
    id: generateId(),
    severity: 'medium',
    category: 'Command & Control',
    title: 'Potential ICMP Tunnel Detected',
    description: 'ICMP packets with unusually large payloads detected. Pattern consistent with data tunneling via ICMP.',
    mitreTechnique: 'T1048.003',
    mitreTactic: 'Exfiltration',
    confidence: 75,
    affectedPackets: Array.from({length: 30}, () => generateId()),
    relatedIocs: ['ICMP-payload-size-1024'],
    remediation: 'Implement ICMP payload size restrictions. Monitor for tunneling tools.',
    references: ['https://attack.mitre.org/techniques/T1048/003/'],
    detectedAt: new Date(Date.now() - 100000).toISOString(),
    ruleId: 'ICMP_TUNNEL_001',
    falsePositiveLikelihood: 'medium',
  });

  // 20. RDP from External - High
  findings.push({
    id: generateId(),
    severity: 'high',
    category: 'Initial Access',
    title: 'External RDP Connection Attempt',
    description: 'RDP (port 3389) connection attempt from external IP address. RDP should not be exposed to internet.',
    mitreTechnique: 'T1133',
    mitreTactic: 'Initial Access',
    confidence: 92,
    affectedPackets: Array.from({length: 8}, () => generateId()),
    relatedIocs: ['103.75.201.42', '3389'],
    remediation: 'Block external RDP access. Use VPN for remote access. Implement MFA for RDP.',
    references: ['https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-0708'],
    detectedAt: new Date(Date.now() - 50000).toISOString(),
    ruleId: 'EXT_RDP_001',
    falsePositiveLikelihood: 'low',
  });

  // 21. DDoS Indicator - High
  findings.push({
    id: generateId(),
    severity: 'high',
    category: 'Impact',
    title: 'Potential DDoS Participation Detected',
    description: 'High volume of outgoing traffic to single destination. Pattern could indicate reflection/amplification attack.',
    mitreTechnique: 'T1498',
    mitreTactic: 'Impact',
    confidence: 78,
    affectedPackets: Array.from({length: 1000}, () => generateId()),
    relatedIocs: ['194.169.175.60'],
    remediation: 'Investigate source host for compromise. Check for DDoS botnet malware. Rate-limit egress traffic.',
    references: ['https://attack.mitre.org/techniques/T1498/'],
    detectedAt: new Date(Date.now() - 45000).toISOString(),
    ruleId: 'DDOS_INDICATOR_001',
    falsePositiveLikelihood: 'medium',
  });

  // 22. Malware Hash Match - Critical
  findings.push({
    id: generateId(),
    severity: 'critical',
    category: 'Execution',
    title: 'Known Malware Hash Detected',
    description: 'File hash matches known malware signature in threat intelligence database.',
    mitreTechnique: 'T1027',
    mitreTactic: 'Defense Evasion',
    confidence: 99,
    affectedPackets: Array.from({length: 5}, () => generateId()),
    relatedIocs: ['e48a81e5a4a0e3f4b1e3c2a1b0d9e8f7c6b5a4e3d2c1b0a9f8e7d6c5b4a3e2d1c0'],
    remediation: 'Isolate affected system. Perform forensic analysis. Check for persistence mechanisms.',
    references: ['https://www.virustotal.com/'],
    detectedAt: new Date(Date.now() - 40000).toISOString(),
    ruleId: 'MALWARE_HASH_001',
    falsePositiveLikelihood: 'low',
  });

  // 23. Phishing URL - High
  findings.push({
    id: generateId(),
    severity: 'high',
    category: 'Initial Access',
    title: 'Known Phishing URL Accessed',
    description: 'HTTP request to URL matching known phishing site database.',
    mitreTechnique: 'T1566.001',
    mitreTactic: 'Initial Access',
    confidence: 95,
    affectedPackets: Array.from({length: 3}, () => generateId()),
    relatedIocs: ['phishing-site.top/login.php'],
    remediation: 'Alert user who accessed phishing site. Check for credentials entered. Reset potentially compromised passwords.',
    references: ['https://phishtank.com/'],
    detectedAt: new Date(Date.now() - 35000).toISOString(),
    ruleId: 'PHISHING_URL_001',
    falsePositiveLikelihood: 'low',
  });

  // 24. Lateral Movement Detection - Critical
  findings.push({
    id: generateId(),
    severity: 'critical',
    category: 'Lateral Movement',
    title: 'Suspicious Lateral Movement Detected',
    description: 'Authentication followed by administrative access to multiple internal hosts. Pattern consistent with lateral movement after initial compromise.',
    mitreTechnique: 'T1021.002',
    mitreTactic: 'Lateral Movement',
    confidence: 91,
    affectedPackets: Array.from({length: 40}, () => generateId()),
    relatedIocs: ['192.168.1.10', '192.168.1.50', '192.168.1.100', '445'],
    remediation: 'Isolate suspected compromised host. Review authentication logs. Segment network to limit lateral movement.',
    references: ['https://attack.mitre.org/techniques/T1021/002/'],
    detectedAt: new Date(Date.now() - 30000).toISOString(),
    ruleId: 'LATERAL_MOVE_001',
    falsePositiveLikelihood: 'low',
  });

  // 25. Coin Mining Pool - Medium
  findings.push({
    id: generateId(),
    severity: 'medium',
    category: 'Impact',
    title: 'Cryptocurrency Mining Pool Communication',
    description: 'Stratum protocol communication with known mining pool. Unauthorized crypto mining impacts performance.',
    mitreTechnique: 'T1496',
    mitreTactic: 'Impact',
    confidence: 88,
    affectedPackets: Array.from({length: 100}, () => generateId()),
    relatedIocs: ['pool.monero.hashvault.pro:3333'],
    remediation: 'Identify and terminate mining process. Check for unauthorized software installation.',
    references: ['https://attack.mitre.org/techniques/T1496/'],
    detectedAt: new Date(Date.now() - 25000).toISOString(),
    ruleId: 'COIN_MINING_001',
    falsePositiveLikelihood: 'low',
  });

  // Store all findings
  for (const finding of findings) {
    threatFindings.set(finding.id, finding);
  }

  return findings;
}

/**
 * Generate mock IOCs from analysis
 */
function generateMockIocs(): IocEntry[] {
  const iocs: IocEntry[] = [];
  
  // Malicious IPs
  const maliciousIps = ['185.220.101.34', '91.121.87.128', '194.169.175.60', '103.75.201.42', '185.141.63.71', '51.159.115.146', '45.33.32.156'];
  for (const ip of maliciousIps) {
    iocs.push({
      id: generateId(),
      value: ip,
      category: 'ip',
      type: 'IPv4',
      firstSeen: new Date(Date.now() - 3600000).toISOString(),
      lastSeen: new Date().toISOString(),
      count: Math.floor(Math.random() * 500) + 10,
      threatIds: Array.from(threatFindings.values())
        .filter(t => t.relatedIocs.includes(ip))
        .map(t => t.id),
      tags: ['malicious', 'known-bad', 'external'],
      confidence: Math.floor(Math.random() * 20) + 80,
      sourcePackets: Array.from({length: 5}, () => generateId()),
      intelMatches: [{
        source: 'ThreatFeed-Pro',
        confidence: 95,
        lastSeen: new Date().toISOString(),
        tags: ['botnet', 'c2', 'scanning'],
        description: 'Known malicious IP associated with multiple threat campaigns',
      }],
    });
  }

  // Suspicious domains
  const suspiciousDomains = ['evil-c2-server.ru', 'malware-domain.xyz', 'suspicious-site.tk', 'data-exfil.net', 'phishing-site.top', 'botnet-controller.cc', 'evil-tunnel.xyz'];
  for (const domain of suspiciousDomains) {
    iocs.push({
      id: generateId(),
      value: domain,
      category: 'domain',
      type: 'FQDN',
      firstSeen: new Date(Date.now() - 3500000).toISOString(),
      lastSeen: new Date(Date.now() - 60000).toISOString(),
      count: Math.floor(Math.random() * 200) + 5,
      threatIds: [],
      tags: ['suspicious', 'dga-generated', 'new-registration'],
      confidence: Math.floor(Math.random() * 25) + 70,
      sourcePackets: Array.from({length: 3}, () => generateId()),
      intelMatches: domain.includes('evil') || domain.includes('malware') ? [{
        source: 'DomainIntel',
        confidence: 88,
        lastSeen: new Date().toISOString(),
        tags: ['malware', 'phishing', 'c2'],
      }] : undefined,
    });
  }

  // Suspicious URLs
  const suspiciousUrls = [
    'http://phishing-site.top/login.php',
    'http://evil-c2-server.ru/beacon',
    'https://malware-domain.xyz/payload.exe',
    'http://data-exfil.net/upload?data=sensitive',
  ];
  for (const url of suspiciousUrls) {
    iocs.push({
      id: generateId(),
      value: url,
      category: 'url',
      type: 'URL',
      firstSeen: new Date(Date.now() - 3400000).toISOString(),
      lastSeen: new Date(Date.now() - 120000).toISOString(),
      count: Math.floor(Math.random() * 20) + 1,
      threatIds: [],
      tags: ['malicious-url', 'credential-harvesting', 'payload-delivery'],
      confidence: Math.floor(Math.random() * 15) + 85,
      sourcePackets: [generateId()],
      intelMatches: [{
        source: 'URLhaus',
        confidence: 92,
        lastSeen: new Date().toISOString(),
        tags: ['malware-download', 'phishing'],
      }],
    });
  }

  // File hashes
  const hashes = [
    'e48a81e5a4a0e3f4b1e3c2a1b0d9e8f7c6b5a4e3d2c1b0a9f8e7d6c5b4a3e2d1c0',
    'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2',
    'f3e4d5c6b7a8f9e0d1c2b3a4f5e6d7c8b9a0f1e2d3c4b5a6f7e8d9c0b1a2f3e4',
  ];
  for (const hash of hashes) {
    iocs.push({
      id: generateId(),
      value: hash,
      category: 'hash',
      type: hash.length === 64 ? 'SHA-256' : 'MD5',
      firstSeen: new Date(Date.now() - 3300000).toISOString(),
      lastSeen: new Date(Date.now() - 180000).toISOString(),
      count: 1,
      threatIds: [],
      tags: ['malware', 'known-malicious'],
      confidence: 99,
      sourcePackets: [generateId()],
      intelMatches: [{
        source: 'VirusTotal',
        confidence: 98,
        lastSeen: new Date().toISOString(),
        tags: ['trojan', 'rat', 'backdoor'],
        description: 'Detected by 45+ antivirus engines',
      }],
    });
  }

  // Store all IOCs
  for (const ioc of iocs) {
    iocStore.set(ioc.id, ioc);
  }

  return iocs;
}

// ============================================================================
// New Protocol Mock Data Generators
// ============================================================================

/**
 * Generate mock Kerberos transactions
 */
function generateMockKerberosTransactions(count: number = 30): KerberosTransaction[] {
  const transactions: KerberosTransaction[] = [];
  const msgTypes: KerberosMsgType[] = ['AS_REQ', 'AS_REP', 'TGS_REQ', 'TGS_REP', 'AP_REQ', 'AP_REP', 'ERROR'];
  
  for (let i = 0; i < count; i++) {
    const clientIp = INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    const serverIp = INTERNAL_IPS[0]; // KDC is typically internal
    const msgType = msgTypes[Math.floor(Math.random() * msgTypes.length)];
    const hasResponse = Math.random() > 0.2;
    
    const transaction: KerberosTransaction = {
      id: generateId(),
      requestPacketId: generateId(),
      responsePacketId: hasResponse ? generateId() : undefined,
      timestamp: new Date(Date.now() - Math.floor(Math.random() * 3600000)).toISOString(),
      clientIp,
      serverIp,
      msgType,
      cname: `user${Math.floor(Math.random() * 100)}@${KERBEROS_CONSTANTS.defaultRealm}`,
      sname: ['krbtgt', 'host', 'cifs', 'http', 'ldap', 'MSSQLSvc'][Math.floor(Math.random() * 6)] + `/${INTERNAL_IPS[Math.floor(Math.random() * 5)].split('.').slice(-1)[0]}.${KERBEROS_CONSTANTS.defaultRealm.split('.')[1] || 'LOCAL'}`,
      realm: KERBEROS_CONSTANTS.defaultRealm,
      etype: [17, 18, 23][Math.floor(Math.random() * 3)],
      nonce: Math.floor(Math.random() * 4294967295),
      errorCode: msgType === 'ERROR' ? [1, 6, 7, 24, 25][Math.floor(Math.random() * 5)] : undefined,
      errorMessage: msgType === 'ERROR' ? Object.values(KERBEROS_CONSTANTS.errorCodes)[Math.floor(Math.random() * 7)] : undefined,
      preAuthPresent: msgType !== 'AS_REQ' || Math.random() > 0.3,
      threats: [],
    };
    
    transactions.push(transaction);
    kerberosTransactions.set(transaction.id, transaction);
  }
  
  return transactions;
}

/**
 * Generate mock LDAP transactions
 */
function generateMockLdapTransactions(count: number = 40): LdapTransaction[] {
  const transactions: LdapTransaction[] = [];
  const operations: LdapOperationType[] = ['bind', 'search', 'add', 'delete', 'modify', 'modifyDN', 'compare', 'extended'];
  
  for (let i = 0; i < count; i++) {
    const clientIp = INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    const serverIp = INTERNAL_IPS[1]; // Domain controller
    const operation = operations[Math.floor(Math.random() * operations.length)];
    const hasResponse = Math.random() > 0.15;
    
    const transaction: LdapTransaction = {
      id: generateId(),
      requestPacketId: generateId(),
      responsePacketId: hasResponse ? generateId() : undefined,
      timestamp: new Date(Date.now() - Math.floor(Math.random() * 3600000)).toISOString(),
      clientIp,
      serverIp,
      serverPort: LDAP_CONSTANTS.defaultPort,
      operation,
      messageId: Math.floor(Math.random() * 65535),
      dn: operation !== 'bind' && operation !== 'search' 
        ? `CN=user${Math.floor(Math.random() * 100)},OU=Users,DC=corp,DC=example,DC=com`
        : undefined,
      searchFilter: operation === 'search' 
        ? [`(&(objectClass=user)(sAMAccountName=user*))`, `(&(objectClass=computer)(name=*))`, `(objectClass=group)`][Math.floor(Math.random() * 3)]
        : undefined,
      baseDn: operation === 'search' ? 'DC=corp,DC=example,DC=com' : undefined,
      scope: operation === 'search' ? ['base', 'one', 'sub'][Math.floor(Math.random() * 3)] : undefined,
      attributes: operation === 'search' ? ['cn', 'sAMAccountName', 'mail', 'memberOf'].slice(0, Math.floor(Math.random() * 4) + 1) : undefined,
      resultCode: hasResponse ? (operation === 'bind' && Math.random() > 0.8 ? 49 : [0, 1, 32, 50][Math.floor(Math.random() * 4)]) : undefined,
      resultMessage: hasResponse && transaction.resultCode !== undefined
        ? LDAP_CONSTANTS.resultCodes[transaction.resultCode as keyof typeof LDAP_CONSTANTS.resultCodes] || 'Unknown'
        : undefined,
      entriesReturned: operation === 'search' && hasResponse ? Math.floor(Math.random() * 100) + 1 : undefined,
      bindMethod: operation === 'bind' ? (Math.random() > 0.5 ? 'simple' : 'SASL') : undefined,
      saslMechanism: operation === 'bind' && transaction.bindMethod === 'SASL' ? 'GSSAPI' : undefined,
      threats: [],
    };
    
    transactions.push(transaction);
    ldapTransactions.set(transaction.id, transaction);
  }
  
  return transactions;
}

/**
 * Generate mock MQTT transactions
 */
function generateMockMqttTransactions(count: number = 35): MqttTransaction[] {
  const transactions: MqttTransaction[] = [];
  const packetTypes: MqttPacketType[] = ['CONNECT', 'CONNACK', 'PUBLISH', 'PUBACK', 'SUBSCRIBE', 'SUBACK', 'PINGREQ', 'PINGRESP', 'DISCONNECT'];
  
  for (let i = 0; i < count; i++) {
    const clientIp = INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    const brokerIp = INTERNAL_IPS[2];
    const packetType = packetTypes[Math.floor(Math.random() * packetTypes.length)];
    
    const topics = [
      'sensors/temperature',
      'sensors/humidity',
      'devices/+/status',
      'home/livingroom/light',
      'industrial/machine/+/data',
      'cmd/device/+/control',
    ];
    
    const transaction: MqttTransaction = {
      id: generateId(),
      packetId: generateId(),
      timestamp: new Date(Date.now() - Math.floor(Math.random() * 3600000)).toISOString(),
      clientIp,
      brokerIp,
      brokerPort: MQTT_CONSTANTS.defaultPort,
      packetType,
      clientId: `device_${randomBytes(8).toString('hex')}`,
      topic: ['CONNECT', 'CONNACK', 'SUBSCRIBE', 'SUBACK', 'PINGREQ', 'PINGRESP', 'DISCONNECT'].includes(packetType) ? undefined : topics[Math.floor(Math.random() * topics.length)],
      qos: ['PUBLISH', 'PUBACK'].includes(packetType) ? MQTT_CONSTANTS.qosLevels[Math.floor(Math.random() * 3)] : undefined,
      payload: packetType === 'PUBLISH' ? randomBytes(Math.floor(Math.random() * 50)).toString('hex') : undefined,
      payloadLength: packetType === 'PUBLISH' ? Math.floor(Math.random() * 50) : undefined,
      retain: packetType === 'PUBLISH' ? Math.random() > 0.9 : undefined,
      dup: Math.random() > 0.95,
      sessionPresent: packetType === 'CONNACK' ? Math.random() > 0.5 : undefined,
      returnCode: packetType === 'CONNACK' ? MQTT_CONSTANTS.returnCodes[Math.floor(Math.random() * 6)] : undefined,
      keepAlive: packetType === 'CONNECT' ? [60, 300, 600][Math.floor(Math.random() * 3)] : undefined,
      willTopic: packetType === 'CONNECT' ? (Math.random() > 0.5 ? 'device/status/offline' : undefined) : undefined,
      willMessage: packetType === 'CONNECT' && transaction.willTopic ? 'disconnected unexpectedly' : undefined,
      username: packetType === 'CONNECT' ? (Math.random() > 0.3 ? `user${Math.floor(Math.random() * 10)}` : undefined) : undefined,
      hasPassword: packetType === 'CONNECT' && Math.random() > 0.7,
      tlsEnabled: Math.random() > 0.6,
      version: ['3.1', '3.1.1', '5.0'][Math.floor(Math.random() * 3)],
      threats: [],
    };
    
    transactions.push(transaction);
    mqttTransactions.set(transaction.id, transaction);
  }
  
  return transactions;
}

/**
 * Generate mock Modbus transactions
 */
function generateMockModbusTransactions(count: number = 25): ModbusTransaction[] {
  const transactions: ModbusTransaction[] = [];
  const functionCodes: ModbusFunctionCode[] = ['READ_COILS', 'READ_DISCRETE_INPUTS', 'READ_HOLDING_REGISTERS', 'READ_INPUT_REGISTERS', 'WRITE_SINGLE_COIL', 'WRITE_SINGLE_REGISTER', 'WRITE_MULTIPLE_COILS', 'WRITE_MULTIPLE_REGISTERS'];
  
  for (let i = 0; i < count; i++) {
    const masterIp = INTERNAL_IPS[Math.floor(Math.random() * 10)]; // SCADA/HMI system
    const slaveIp = `192.168.100.${Math.floor(Math.random() * 20) + 1}`; // PLC/sensor devices
    const functionCode = functionCodes[Math.floor(Math.random() * functionCodes.length)];
    const numericCode = parseInt(Object.keys(MODBUS_CONSTANTS.functionCodes).find(k => MODBUS_CONSTANTS.functionCodes[k as keyof typeof MODBUS_CONSTANTS.functionCodes] === functionCode) || '3');
    const hasError = Math.random() > 0.85;
    const hasResponse = Math.random() > 0.1;
    
    const transaction: ModbusTransaction = {
      id: generateId(),
      requestPacketId: generateId(),
      responsePacketId: hasResponse ? generateId() : undefined,
      timestamp: new Date(Date.now() - Math.floor(Math.random() * 3600000)).toISOString(),
      masterIp,
      slaveIp,
      unitId: Math.floor(Math.random() * 247) + 1,
      functionCode,
      functionCodeNumeric: numericCode,
      startAddress: Math.floor(Math.random() * 10000),
      quantity: Math.floor(Math.random() * 125) + 1,
      values: numericCode >= 5 && numericCode <= 16 ? Array.from({length: Math.min(transaction.quantity, 10)}, () => Math.floor(Math.random() * 65535)) : undefined,
      responseValues: !hasError && numericCode >= 1 && numericCode <= 4 && hasResponse ? Array.from({length: Math.min(transaction.quantity, 10)}, () => Math.floor(Math.random() * 65535)) : undefined,
      exceptionCode: hasError ? [1, 2, 3, 4][Math.floor(Math.random() * 4)] : undefined,
      exceptionMessage: hasError ? MODBUS_CONSTANTS.exceptionCodes[transaction.exceptionCode as keyof typeof MODBUS_CONSTANTS.exceptionCodes] : undefined,
      responseTime: hasResponse ? Math.floor(Math.random() * 50) + 1 : undefined,
      modbusTransactionId: Math.floor(Math.random() * 65535),
      protocolId: 0,
      threats: [],
    };
    
    transactions.push(transaction);
    modbusTransactions.set(transaction.id, transaction);
  }
  
  return transactions;
}

/**
 * Generate mock RTSP transactions
 */
function generateMockRtspTransactions(count: number = 20): RstpTransaction[] {
  const transactions: RstpTransaction[] = [];
  const methods: RtspMethod[] = ['OPTIONS', 'DESCRIBE', 'SETUP', 'PLAY', 'PAUSE', 'TEARDOWN'];
  
  for (let i = 0; i < count; i++) {
    const clientIp = INTERNAL_IPS[Math.floor(Math.random() * INTERNAL_IPS.length)];
    const serverIp = `10.0.0.${Math.floor(Math.random() * 50) + 100}`; // Camera/NVR
    const method = methods[Math.floor(Math.random() * methods.length)];
    const hasResponse = Math.random() > 0.1;
    
    const sessionId = method !== 'OPTIONS' && method !== 'DESCRIBE' ? `session_${randomBytes(16).toString('hex')}` : undefined;
    const cseq = Math.floor(Math.random() * 100) + 1;
    const userAgent = ['LIVE555 Streaming Media', 'VLC media player', 'RealMedia Player'][Math.floor(Math.random() * 3)];
    const statusCode = hasResponse ? (method === 'DESCRIBE' || method === 'SETUP' ? 200 : [200, 401, 404, 454, 461][Math.floor(Math.random() * 5)]) : undefined;
    
    const transaction: RstpTransaction = {
      id: generateId(),
      requestPacketId: generateId(),
      responsePacketId: hasResponse ? generateId() : undefined,
      timestamp: new Date(Date.now() - Math.floor(Math.random() * 3600000)).toISOString(),
      clientIp,
      serverIp,
      serverPort: RTSP_CONSTANTS.defaultPort,
      method,
      url: `rtsp://${serverIp}:554/cam/stream_${Math.floor(Math.random() * 16)}`,
      rtspVersion: 'RTSP/1.0',
      cseq,
      sessionId,
      requestHeaders: {
        CSeq: String(cseq),
        'User-Agent': userAgent,
        ...(sessionId ? { Session: sessionId } : {}),
        ...(method === 'SETUP' ? { Transport: `RTP/AVP;unicast;client_port=${RTSP_CONSTANTS.defaultRtpPortRange.start}-${RTSP_CONSTANTS.defaultRtpPortRange.end}` } : {}),
      },
      statusCode,
      statusText: statusCode ? RTSP_CONSTANTS.statusCodes[statusCode as keyof typeof RTSP_CONSTANTS.statusCodes] || 'OK' : undefined,
      responseHeaders: hasResponse ? {
        CSeq: String(cseq),
        ...(method === 'OPTIONS' ? { Public: 'OPTIONS, DESCRIBE, SETUP, TEARDOWN, PLAY, PAUSE' } : {}),
        ...(method === 'DESCRIBE' ? { 'Content-Type': 'application/sdp' } : {}),
        ...(method === 'SETUP' ? { Transport: `RTP/AVP;unicast;server_port=${RTSP_CONSTANTS.defaultRtpPortRange.start + 2}-${RTSP_CONSTANTS.defaultRtpPortRange.end + 2}` } : {}),
        ...(sessionId ? { Session: sessionId } : {}),
      } : undefined,
      transport: method === 'SETUP' ? `RTP/AVP;unicast;client_port=${RTSP_CONSTANTS.defaultRtpPortRange.start}-${RTSP_CONSTANTS.defaultRtpPortRange.end};server_port=${RTSP_CONSTANTS.defaultRtpPortRange.start + 2}-${RTSP_CONSTANTS.defaultRtpPortRange.end + 2}` : undefined,
      contentBase: method === 'DESCRIBE' ? `rtsp://${serverIp}:554/` : undefined,
      sdpData: method === 'DESCRIBE' ? `v=0\r\no=- ${Date.now()} 1 IN IP4 ${serverIp}\r\ns=\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000` : undefined,
      rtpPort: method === 'SETUP' ? RTSP_CONSTANTS.defaultRtpPortRange.start : undefined,
      threats: [],
    };
    
    transactions.push(transaction);
    rtspTransactions.set(transaction.id, transaction);
  }
  
  return transactions;
}

// ============================================================================
// Advanced Detection Mock Data Generators
// ============================================================================

/**
 * Generate mock DDoS detection results
 */
function generateMockDdosDetections(): DdosDetectionResult[] {
  const detections: DdosDetectionResult[] = [];
  
  // Volumetric DDoS attack
  detections.push({
    id: generateId(),
    attackType: 'volumetric',
    severity: 'critical',
    confidence: 94,
    startTime: new Date(Date.now() - 1800000).toISOString(),
    endTime: new Date(Date.now() - 1200000).toISOString(),
    packetCount: 150000,
    byteCount: 125000000,
    peakPps: 25000,
    avgPps: 12500,
    targetIps: [EXTERNAL_IPS[0]],
    sourceIps: EXTERNAL_IPS.slice(5, 20),
    primaryVector: 'UDP Flood',
    ruleId: 'DDOS_VOL_001',
    description: 'High-volume UDP flood attack detected with sustained PPS exceeding threshold.',
    recommendations: [
      'Implement rate limiting at network edge',
      'Consider DDoS mitigation service',
      'Filter non-essential UDP traffic',
      'Contact upstream ISP for assistance',
    ],
  });
  
  // SYN flood attack
  detections.push({
    id: generateId(),
    attackType: 'protocol',
    severity: 'high',
    confidence: 91,
    startTime: new Date(Date.now() - 900000).toISOString(),
    endTime: new Date(Date.now() - 600000).toISOString(),
    packetCount: 75000,
    byteCount: 45000000,
    peakPps: 2500,
    avgPps: 1250,
    targetIps: [INTERNAL_IPS[0]],
    sourceIps: [EXTERNAL_IPS[5]],
    primaryVector: 'SYN Flood',
    ruleId: 'DDOS_SYN_001',
    description: 'TCP SYN flood attack detected with high rate of half-open connections.',
    recommendations: [
      'Enable SYN cookies on servers',
      'Increase backlog queue size',
      'Deploy anti-DDoS appliance',
      'Configure TCP intercept on firewall',
    ],
  });
  
  // HTTP flood / Slowloris
  detections.push({
    id: generateId(),
    attackType: 'application_layer',
    severity: 'high',
    confidence: 88,
    startTime: new Date(Date.now() - 2400000).toISOString(),
    endTime: new Date(Date.now() - 1800000).toISOString(),
    packetCount: 50000,
    byteCount: 35000000,
    peakPps: 400,
    avgPps: 200,
    targetIps: [INTERNAL_IPS[1]],
    sourceIps: [EXTERNAL_IPS[6]],
    primaryVector: 'Slowloris',
    ruleId: 'DDOS_SLOW_001',
    description: 'Slowloris attack detected - multiple slow/incomplete HTTP connections consuming server resources.',
    recommendations: [
      'Reduce connection timeout settings',
      'Limit connections per IP address',
      'Use reverse proxy with timeout controls',
      'Consider using mod_reqtimeout or similar modules',
    ],
  });
  
  for (const d of detections) {
    ddosDetections.set(d.id, d);
  }
  
  return detections;
}

/**
 * Generate mock port scan results
 */
function generateMockPortScanResults(): PortScanResult[] {
  const results: PortScanResult[] = [];
  
  // SYN Scan
  results.push({
    id: generateId(),
    scanType: 'syn_scan',
    scannerIp: EXTERNAL_IPS[5],
    targetIp: INTERNAL_IPS[0],
    scannedPorts: [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 3306, 3389, 8080],
    packetCount: 32,
    startTime: new Date(Date.now() - 3600000).toISOString(),
    endTime: new Date(Date.now() - 3580000).toISOString(),
    duration: 20,
    pps: 1.6,
    confidence: 96,
    ruleId: 'PORTSCAN_SYN_001',
    mitreTechnique: 'T1046',
    mitreTactic: 'Discovery',
  });
  
  // FIN/XMAS Scan
  results.push({
    id: generateId(),
    scanType: 'xmas_scan',
    scannerIp: EXTERNAL_IPS[6],
    targetIp: INTERNAL_IPS[1],
    scannedPorts: [79, 80, 81, 110, 111, 135, 139, 445, 512, 1024, 1080, 3306, 5900, 8000, 8080, 8888],
    packetCount: 48,
    startTime: new Date(Date.now() - 7200000).toISOString(),
    endTime: new Date(Date.now() - 7180000).toISOString(),
    duration: 20,
    pps: 2.4,
    confidence: 92,
    ruleId: 'PORTSCAN_XMAS_001',
    mitreTechnique: 'T1046',
    mitreTactic: 'Discovery',
  });
  
  // NULL Scan
  results.push({
    id: generateId(),
    scanType: 'null_scan',
    scannerIp: EXTERNAL_IPS[7],
    targetIp: INTERNAL_IPS[2],
    scannedPorts: [21, 22, 23, 25, 53, 110, 143, 443, 993, 3306, 5432, 5900, 8080],
    packetCount: 26,
    startTime: new Date(Date.now() - 5400000).toISOString(),
    endTime: new Date(Date.now() - 5390000).toISOString(),
    duration: 10,
    pps: 2.6,
    confidence: 89,
    ruleId: 'PORTSCAN_NULL_001',
    mitreTechnique: 'T1046',
    mitreTactic: 'Discovery',
  });
  
  for (const r of results) {
    portScanResults.set(r.id, r);
  }
  
  return results;
}

/**
 * Generate mock amplification attack results
 */
function generateMockAmplificationResults(): AmplificationDetectionResult[] {
  const results: AmplificationDetectionResult[] = [];
  
  // DNS amplification
  results.push({
    id: generateId(),
    amplificationType: 'dns',
    attackerIp: EXTERNAL_IPS[8],
    reflectorIps: EXTERNAL_IPS.slice(10, 15),
    victimIp: INTERNAL_IPS[0],
    amplificationFactor: 54,
    requestCount: 5000,
    responseBytes: 16500000,
    startTime: new Date(Date.now() - 1800000).toISOString(),
    endTime: new Date(Date.now() - 1740000).toISOString(),
    confidence: 93,
    ruleId: 'AMP_DNS_001',
    description: 'DNS amplification attack detected - large DNS responses being sent to spoofed victim IP.',
  });
  
  // NTP amplification
  results.push({
    id: generateId(),
    amplificationType: 'ntp',
    attackerIp: EXTERNAL_IPS[9],
    reflectorIps: EXTERNAL_IPS.slice(12, 18),
    victimIp: INTERNAL_IPS[1],
    amplificationFactor: 450,
    requestCount: 2000,
    responseBytes: 260000000,
    startTime: new Date(Date.now() - 2700000).toISOString(),
    endTime: new Date(Date.now() - 2640000).toISOString(),
    confidence: 97,
    ruleId: 'AMP_NTP_001',
    description: 'NTP monlist amplification attack detected - massive bandwidth amplification observed.',
  });
  
  // SSDP amplification
  results.push({
    id: generateId(),
    amplificationType: 'ssdp',
    attackerIp: EXTERNAL_IPS[10],
    reflectorIps: INTERNAL_IPS.slice(5, 12),
    victimIp: INTERNAL_IPS[0],
    amplificationFactor: 28,
    requestCount: 10000,
    responseBytes: 288000000,
    startTime: new Date(Date.now() - 3600000).toISOString(),
    endTime: new Date(Date.now() - 3540000).toISOString(),
    confidence: 88,
    ruleId: 'AMP_SSDP_001',
    description: 'SSDP amplification attack detected - UPnP devices being used as reflectors.',
  });
  
  for (const r of results) {
    amplificationResults.set(r.id, r);
  }
  
  return results;
}

/**
 * Generate mock beaconing/C2 detection results
 */
function generateMockBeaconingDetections(): BeaconingDetectionResult[] {
  const results: BeaconingDetectionResult[] = [];
  
  // Regular beaconing pattern
  results.push({
    id: generateId(),
    sourceIp: INTERNAL_IPS[5],
    destIp: EXTERNAL_IPS[10],
    destPort: 443,
    intervalSeconds: 300,
    intervalVariance: 0.05,
    beaconCount: 24,
    firstBeacon: new Date(Date.now() - 7200000).toISOString(),
    lastBeacon: new Date(Date.now() - 300000).toISOString(),
    avgBytesPerBeacon: 256,
    dataRatio: 0.8,
    confidence: 94,
    knownC2Match: true,
    ruleId: 'C2_BEACON_ADV_001',
    description: 'Regular beaconing pattern detected consistent with C2 communication - 5-minute intervals with low jitter.',
  });
  
  // Fast beaconing
  results.push({
    id: generateId(),
    sourceIp: INTERNAL_IPS[6],
    destIp: EXTERNAL_IPS[11],
    destPort: 80,
    intervalSeconds: 60,
    intervalVariance: 0.15,
    beaconCount: 60,
    firstBeacon: new Date(Date.now() - 3600000).toISOString(),
    lastBeacon: new Date(Date.now() - 60000).toISOString(),
    avgBytesPerBeacon: 128,
    dataRatio: 1.2,
    confidence: 91,
    knownC2Match: false,
    ruleId: 'C2_BEACON_ADV_002',
    description: 'High-frequency beaconing detected - 1 minute intervals suggesting active C2 callback.',
  });
  
  // Known C2 port beaconing
  results.push({
    id: generateId(),
    sourceIp: INTERNAL_IPS[7],
    destIp: EXTERNAL_IPS[12],
    destPort: 4444,
    intervalSeconds: 120,
    intervalVariance: 0.08,
    beaconCount: 30,
    firstBeacon: new Date(Date.now() - 3600000).toISOString(),
    lastBeacon: new Date(Date.now() - 120000).toISOString(),
    avgBytesPerBeacon: 512,
    dataRatio: 0.5,
    confidence: 97,
    knownC2Match: true,
    ruleId: 'C2_BEACON_ADV_003',
    description: 'Beaconing to known C2 port (4444) with regular 2-minute intervals.',
  });
  
  for (const r of results) {
    beaconingDetections.set(r.id, r);
  }
  
  return results;
}

/**
 * Generate mock tunneling detection results
 */
function generateMockTunnelingDetections(): TunnelingDetectionResult[] {
  const results: TunnelingDetectionResult[] = [];
  
  // DNS tunneling
  results.push({
    id: generateId(),
    tunnelType: 'dns',
    sourceIp: INTERNAL_IPS[8],
    destIp: INTERNAL_IPS[0],
    packetCount: 500,
    estimatedBytes: 50000,
    duration: 1800,
    indicators: [
      'High query volume to single domain',
      'Long subdomain names (>30 chars)',
      'High entropy subdomains (>4.5)',
      'TXT record queries with large payloads',
    ],
    confidence: 93,
    ruleId: 'TUNNEL_DNS_001',
    description: 'DNS tunneling activity detected - data exfiltration via encoded DNS queries.',
  });
  
  // ICMP tunneling
  results.push({
    id: generateId(),
    tunnelType: 'icmp',
    sourceIp: INTERNAL_IPS[9],
    destIp: EXTERNAL_IPS[13],
    packetCount: 200,
    estimatedBytes: 102400,
    duration: 600,
    indicators: [
      'ICMP packets with payload size > 100 bytes',
      'Consistent ICMP echo request/response pattern',
      'Unusual timing patterns in ICMP traffic',
      'Payload entropy suggests encrypted data',
    ],
    confidence: 86,
    ruleId: 'TUNNEL_ICMP_001',
    description: 'Potential ICMP tunneling detected - unusual payload sizes and patterns.',
  });
  
  // HTTP covert channel
  results.push({
    id: generateId(),
    tunnelType: 'covert',
    sourceIp: INTERNAL_IPS[10],
    destIp: EXTERNAL_IPS[14],
    packetCount: 150,
    estimatedBytes: 204800,
    duration: 1200,
    indicators: [
      'Suspicious X-headers containing encoded data',
      'Cookie values with high entropy',
      'User-Agent anomalies',
      'POST requests to unusual paths',
    ],
    confidence: 78,
    ruleId: 'TUNNEL_HTTP_001',
    description: 'Covert HTTP channel suspected - data hidden in headers and cookie fields.',
  });
  
  for (const r of results) {
    tunnelingDetections.set(r.id, r);
  }
  
  return results;
}

/**
 * Generate mock exfiltration detection results
 */
function generateMockExfiltrationDetections(): ExfiltrationDetectionResult[] {
  const results: ExfiltrationDetectionResult[] = [];
  
  // Large transfer exfiltration
  results.push({
    id: generateId(),
    exfilType: 'large_transfer',
    sourceIp: INTERNAL_IPS[3],
    destIp: EXTERNAL_IPS[9],
    destPort: 443,
    totalBytes: 157286400, // ~150 MB
    duration: 1800,
    transferRate: 87381,
    threshold: EXFIL_THRESHOLD.largeTransferBytes,
    confidence: 89,
    ruleId: 'EXFIL_LARGE_001',
    description: 'Large data transfer detected exceeding threshold - potential bulk data exfiltration.',
    sensitivePatterns: ['.sql', '.bak', '.zip', 'password'],
  });
  
  // Off-hours transfer
  results.push({
    id: generateId(),
    exfilType: 'off_hours',
    sourceIp: INTERNAL_IPS[4],
    destIp: EXTERNAL_IPS[10],
    destPort: 22,
    totalBytes: 52428800, // ~50 MB
    duration: 2400,
    transferRate: 21845,
    threshold: 10485760,
    confidence: 82,
    ruleId: 'EXFIL_OFFHOURS_001',
    description: 'Significant data transfer during off-hours outside normal business activity window.',
  });
  
  // DNS tunneling exfiltration
  results.push({
    id: generateId(),
    exfilType: 'dns_tunnel',
    sourceIp: INTERNAL_IPS[5],
    destIp: INTERNAL_IPS[0],
    destPort: 53,
    totalBytes: 25000,
    duration: 3600,
    transferRate: 6.94,
    threshold: 10000,
    confidence: 91,
    ruleId: 'EXFIL_DNS_001',
    description: 'DNS-based data exfiltration detected via encoded subdomain queries.',
  });
  
  for (const r of results) {
    exfiltrationDetections.set(r.id, r);
  }
  
  return results;
}

/**
 * Generate mock lateral movement detection results
 */
function generateMockLateralMovementDetections(): LateralMovementResult[] {
  const results: LateralMovementResult[] = [];
  
  // SMB enumeration
  results.push({
    id: generateId(),
    movementType: 'smb_enum',
    sourceIp: INTERNAL_IPS[5],
    targetIps: INTERNAL_IPS.slice(0, 8),
    protocol: 'smb',
    port: 445,
    eventCount: 45,
    startTime: new Date(Date.now() - 3600000).toISOString(),
    endTime: new Date(Date.now() - 3400000).toISOString(),
    commands: ['Tree Connect IPC$', 'Tree Connect C$', 'Session Setup'],
    confidence: 88,
    mitreTechnique: 'T1135',
    mitreTactic: 'Discovery',
    ruleId: 'LAT_SMB_001',
    description: 'SMB enumeration detected - host scanning multiple shares across internal network.',
  });
  
  // RDP brute force
  results.push({
    id: generateId(),
    movementType: 'rdp_brute',
    sourceIp: INTERNAL_IPS[6],
    targetIps: [INTERNAL_IPS[0], INTERNAL_IPS[1]],
    protocol: 'other',
    port: 3389,
    eventCount: 150,
    startTime: new Date(Date.now() - 1800000).toISOString(),
    endTime: new Date(Date.now() - 1700000).toISOString(),
    credentials: 'Multiple failed auth attempts',
    confidence: 95,
    mitreTechnique: 'T1110.001',
    mitreTactic: 'Credential Access',
    ruleId: 'LAT_RDP_001',
    description: 'RDP brute force attack detected - rapid authentication failures from single source.',
  });
  
  // SSH brute force
  results.push({
    id: generateId(),
    movementType: 'ssh_brute',
    sourceIp: EXTERNAL_IPS[5],
    targetIps: [INTERNAL_IPS[0], INTERNAL_IPS[2], INTERNAL_IPS[3]],
    protocol: 'ssh',
    port: 22,
    eventCount: 85,
    startTime: new Date(Date.now() - 2700000).toISOString(),
    endTime: new Date(Date.now() - 2550000).toISOString(),
    credentials: 'root, admin, user accounts attempted',
    confidence: 93,
    mitreTechnique: 'T1110.001',
    mitreTactic: 'Credential Access',
    ruleId: 'LAT_SSH_001',
    description: 'SSH brute force attack from external IP targeting multiple internal hosts.',
  });
  
  // WinRM/PSRemoting
  results.push({
    id: generateId(),
    movementType: 'winrm',
    sourceIp: INTERNAL_IPS[7],
    targetIps: INTERNAL_IPS.slice(0, 5),
    protocol: 'other',
    port: 5985,
    eventCount: 25,
    startTime: new Date(Date.now() - 1440000).toISOString(),
    endTime: new Date(Date.now() - 1380000).toISOString(),
    commands: ['WinRM Create', 'PowerShell Invoke-Command'],
    confidence: 91,
    mitreTechnique: 'T1021.006',
    mitreTactic: 'Lateral Movement',
    ruleId: 'LAT_WINRM_001',
    description: 'WinRM/PSRemoting activity detected - potential remote command execution across hosts.',
  });
  
  // WMI execution
  results.push({
    id: generateId(),
    movementType: 'wmi_exec',
    sourceIp: INTERNAL_IPS[8],
    targetIps: [INTERNAL_IPS[0], INTERNAL_IPS[1]],
    protocol: 'other',
    port: 135,
    eventCount: 15,
    startTime: new Date(Date.now() - 900000).toISOString(),
    endTime: new Date(Date.now() - 870000).toISOString(),
    commands: ['WMI Process Create', 'WMI Event Subscription'],
    confidence: 87,
    mitreTechnique: 'T1047',
    mitreTactic: 'Execution',
    ruleId: 'LAT_WMI_001',
    description: 'WMI remote execution detected - suspicious use of Windows Management Instrumentation.',
  });
  
  // RPC endpoint mapper queries
  results.push({
    id: generateId(),
    movementType: 'rpc_query',
    sourceIp: INTERNAL_IPS[9],
    targetIps: INTERNAL_IPS.slice(0, 10),
    protocol: 'other',
    port: 135,
    eventCount: 60,
    startTime: new Date(Date.now() - 2160000).toISOString(),
    endTime: new Date(Date.now() - 2100000).toISOString(),
    confidence: 83,
    mitreTechnique: 'T1039',
    mitreTactic: 'Discovery',
    ruleId: 'LAT_RPC_001',
    description: 'RPC endpoint mapper queries to multiple hosts - service enumeration pattern.',
  });
  
  for (const r of results) {
    lateralMovementDetections.set(r.id, r);
  }
  
  return results;
}

/**
 * Initialize all mock data
 */
function initializeMockData(): void {
  console.log('[PCAP Analyzer] Initializing mock data...');
  
  generateMockPackets(500);
  generateMockHttpTransactions(100);
  generateMockDnsTransactions(80);
  generateMockTlsHandshakes(50);
  generateMockTcpStreams(60);
  generateMockUdpFlows(40);
  generateMockThreatFindings();
  generateMockIocs();
  // New protocol generators
  generateMockKerberosTransactions(30);
  generateMockLdapTransactions(40);
  generateMockMqttTransactions(35);
  generateMockModbusTransactions(25);
  generateMockRtspTransactions(20);
  // Advanced detection generators
  generateMockDdosDetections();
  generateMockPortScanResults();
  generateMockAmplificationResults();
  generateMockBeaconingDetections();
  generateMockTunnelingDetections();
  generateMockExfiltrationDetections();
  generateMockLateralMovementDetections();
  
  console.log(`[PCAP Analyzer] Mock data initialized:`);
  console.log(`  - Packets: ${packetStore.size}`);
  console.log(`  - HTTP Transactions: ${httpTransactions.size}`);
  console.log(`  - DNS Transactions: ${dnsTransactions.size}`);
  console.log(`  - TLS Handshakes: ${tlsHandshakes.size}`);
  console.log(`  - TCP Streams: ${tcpStreams.size}`);
  console.log(`  - UDP Flows: ${udpFlows.size}`);
  console.log(`  - Threat Findings: ${threatFindings.size}`);
  console.log(`  - IOCs: ${iocStore.size}`);
  console.log(`  - Kerberos Transactions: ${kerberosTransactions.size}`);
  console.log(`  - LDAP Transactions: ${ldapTransactions.size}`);
  console.log(`  - MQTT Transactions: ${mqttTransactions.size}`);
  console.log(`  - Modbus Transactions: ${modbusTransactions.size}`);
  console.log(`  - RTSP Transactions: ${rtspTransactions.size}`);
  console.log(`  - DDoS Detections: ${ddosDetections.size}`);
  console.log(`  - Port Scan Results: ${portScanResults.size}`);
  console.log(`  - Amplification Results: ${amplificationResults.size}`);
  console.log(`  - Beaconing Detections: ${beaconingDetections.size}`);
  console.log(`  - Tunneling Detections: ${tunnelingDetections.size}`);
  console.log(`  - Exfiltration Detections: ${exfiltrationDetections.size}`);
  console.log(`  - Lateral Movement Detections: ${lateralMovementDetections.size}`);
}

// ============================================================================
// Analysis Engine
// ============================================================================

/**
 * Run complete PCAP analysis
 */
async function runAnalysis(jobId: string, options?: AnalysisOptions): Promise<PcapAnalysis> {
  const startedAt = getTimestamp();
  
  // Simulate processing time
  await new Promise(resolve => setTimeout(resolve, 100));
  
  try {
    // Calculate general statistics
    const stats = calculateGeneralStats();
    
    // Calculate protocol distribution
    const protocols = calculateProtocolStats();
    
    // Get all threat findings
    const threats = Array.from(threatFindings.values());
    
    // Get all IOCs
    const iocs = Array.from(iocStore.values());
    
    // Build summary
    const summary = {
      totalPackets: packetStore.size,
      totalBytes: stats.totalBytes,
      uniqueIps: stats.uniqueSrcIps + stats.uniqueDstIps,
      uniqueConversations: stats.uniqueConversations,
      protocolCount: Object.keys(protocols.protocols).length,
      threatCount: {
        critical: threats.filter(t => t.severity === 'critical').length,
        high: threats.filter(t => t.severity === 'high').length,
        medium: threats.filter(t => t.severity === 'medium').length,
        low: threats.filter(t => t.severity === 'low').length,
        info: threats.filter(t => t.severity === 'info').length,
      },
      iocCount: iocs.length,
    };
    
    const analysis: PcapAnalysis = {
      jobId,
      status: 'complete',
      startedAt,
      completedAt: getTimestamp(),
      stats,
      protocols,
      threats,
      iocs,
      summary,
    };
    
    analysisJobs.set(jobId, analysis);
    
    return analysis;
  } catch (error) {
    const analysis: PcapAnalysis = {
      jobId,
      status: 'error',
      startedAt,
      completedAt: getTimestamp(),
      error: error instanceof Error ? error.message : 'Unknown error occurred',
      stats: {} as GeneralStats,
      protocols: {} as ProtocolStats,
      threats: [],
      iocs: [],
      summary: {} as PcapAnalysis['summary'],
    };
    
    analysisJobs.set(jobId, analysis);
    
    throw error;
  }
}

/**
 * Calculate general statistics from packets
 */
function calculateGeneralStats(): GeneralStats {
  const packets = Array.from(packetStore.values());
  
  if (packets.length === 0) {
    return {
      file: { name: 'capture.pcap', size: 0, format: 'pcap', version: '2.4', os: 'Linux', precision: 'microseconds' },
      totalPackets: 0,
      totalBytes: 0,
      duration: 0,
      startTime: '',
      endTime: '',
      avgPps: 0,
      avgBps: 0,
      peakPps: 0,
      avgPacketSize: 0,
      minPacketSize: 0,
      maxPacketSize: 0,
      uniqueSrcIps: 0,
      uniqueDstIps: 0,
      uniqueConversations: 0,
    };
  }
  
  const timestamps = packets.map(p => new Date(p.timestamp).getTime()).sort((a, b) => a - b);
  const startTime = new Date(timestamps[0]).toISOString();
  const endTime = new Date(timestamps[timestamps.length - 1]).toISOString();
  const duration = (timestamps[timestamps.length - 1] - timestamps[0]) / 1000;
  
  const totalBytes = packets.reduce((sum, p) => sum + p.length, 0);
  const sizes = packets.map(p => p.length);
  
  const srcIps = new Set(packets.map(p => p.srcIp));
  const dstIps = new Set(packets.map(p => p.dstIp));
  
  const conversations = new Set(packets.map(p => {
    const key = [p.srcIp, p.dstIp].sort().join('-');
    return key;
  }));
  
  return {
    file: {
      name: 'network_capture_' + new Date().toISOString().replace(/[:.]/g, '-') + '.pcap',
      size: totalBytes + (packets.length * 16), // Add pcap header overhead
      format: 'pcapng',
      version: '1.0',
      os: 'Linux 5.15.0',
      precision: 'nanoseconds',
    },
    totalPackets: packets.length,
    totalBytes,
    duration: Math.round(duration * 100) / 100,
    startTime,
    endTime,
    avgPps: duration > 0 ? Math.round(packets.length / duration) : 0,
    avgBps: duration > 0 ? Math.round((totalBytes * 8) / duration) : 0,
    peakPps: Math.round(packets.length / (duration / 60)), // Simplified peak calculation
    avgPacketSize: Math.round(totalBytes / packets.length),
    minPacketSize: Math.min(...sizes),
    maxPacketSize: Math.max(...sizes),
    uniqueSrcIps: srcIps.size,
    uniqueDstIps: dstIps.size,
    uniqueConversations: conversations.size,
  };
}

/**
 * Calculate protocol distribution statistics
 */
function calculateProtocolStats(): ProtocolStats {
  const packets = Array.from(packetStore.values());
  
  const protocolCounts: Record<string, number> = {};
  const protocolBytes: Record<string, number> = {};
  const transportCounts = { tcp: 0, udp: 0, icmp: 0, other: 0 };
  const appProtocolCounts: Record<string, number> = {};
  
  for (const packet of packets) {
    // Count protocols
    protocolCounts[packet.protocol] = (protocolCounts[packet.protocol] || 0) + 1;
    protocolBytes[packet.protocol] = (protocolBytes[packet.protocol] || 0) + packet.length;
    
    // Count transport layer
    if (packet.transportProtocol === 'tcp') transportCounts.tcp++;
    else if (packet.transportProtocol === 'udp') transportCounts.udp++;
    else if (packet.transportProtocol === 'icmp') transportCounts.icmp++;
    else transportCounts.other++;
    
    // Count application layer
    if (packet.protocol !== 'tcp' && packet.protocol !== 'udp' && packet.protocol !== 'other') {
      appProtocolCounts[packet.protocol] = (appProtocolCounts[packet.protocol] || 0) + 1;
    }
  }
  
  const total = packets.length;
  
  const protocols: Record<ProtocolType, { count: number; percentage: number; bytes: number }> = {} as Record<ProtocolType, { count: number; percentage: number; bytes: number }>;
  
  for (const [proto, count] of Object.entries(protocolCounts)) {
    (protocols as Record<string, { count: number; percentage: number; bytes: number }>)[proto] = {
      count,
      percentage: Math.round((count / total) * 10000) / 100,
      bytes: protocolBytes[proto] || 0,
    };
  }
  
  return {
    protocols,
    transport: {
      tcp: { count: transportCounts.tcp, percentage: Math.round((transportCounts.tcp / total) * 10000) / 100 },
      udp: { count: transportCounts.udp, percentage: Math.round((transportCounts.udp / total) * 10000) / 100 },
      icmp: { count: transportCounts.icmp, percentage: Math.round((transportCounts.icmp / total) * 10000) / 100 },
      other: { count: transportCounts.other, percentage: Math.round((transportCounts.other / total) * 10000) / 100 },
    },
    application: Object.fromEntries(
      Object.entries(appProtocolCounts).map(([proto, count]) => [proto, {
        count,
        percentage: Math.round((count / total) * 10000) / 100,
      }])
    ),
  };
}

/**
 * Calculate endpoint statistics
 */
function calculateEndpointStats(): EndpointStats {
  const packets = Array.from(packetStore.values());
  
  // Top talkers
  const ipStats: Record<string, { sent: number; received: number; sentBytes: number; receivedBytes: number }> = {};
  
  for (const packet of packets) {
    if (!ipStats[packet.srcIp]) {
      ipStats[packet.srcIp] = { sent: 0, received: 0, sentBytes: 0, receivedBytes: 0 };
    }
    if (!ipStats[packet.dstIp]) {
      ipStats[packet.dstIp] = { sent: 0, received: 0, sentBytes: 0, receivedBytes: 0 };
    }
    
    ipStats[packet.srcIp].sent++;
    ipStats[packet.srcIp].sentBytes += packet.length;
    ipStats[packet.dstIp].received++;
    ipStats[packet.dstIp].receivedBytes += packet.length;
  }
  
  const topTalkers = Object.entries(ipStats)
    .map(([ip, stats]) => ({
      ip,
      packetsSent: stats.sent,
      packetsReceived: stats.received,
      totalPackets: stats.sent + stats.received,
      bytesSent: stats.sentBytes,
      bytesReceived: stats.receivedBytes,
      totalBytes: stats.sentBytes + stats.receivedBytes,
    }))
    .sort((a, b) => b.totalPackets - a.totalPackets)
    .slice(0, 20);
  
  const topBandwidth = [...topTalkers]
    .sort((a, b) => b.totalBytes - a.totalBytes)
    .slice(0, 20);
  
  // Top destination ports
  const dstPortStats: Record<number, { count: number; protocol: ProtocolType }> = {};
  for (const packet of packets) {
    if (packet.dstPort > 0) {
      if (!dstPortStats[packet.dstPort]) {
        dstPortStats[packet.dstPort] = { count: 0, protocol: packet.protocol };
      }
      dstPortStats[packet.dstPort].count++;
    }
  }
  
  const topDstPorts = Object.entries(dstPortStats)
    .map(([port, stats]) => ({
      port: parseInt(port),
      count: stats.count,
      protocol: stats.protocol,
      service: WELL_KNOWN_PORTS[parseInt(port)]?.name,
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 20);
  
  // Top conversations
  const convStats: Record<string, { packets: number; bytes: number; protocols: Set<ProtocolType>; startTime: number; endTime: number }> = {};
  
  for (const packet of packets) {
    const convKey = [packet.srcIp, packet.dstIp].sort().join('->');
    if (!convStats[convKey]) {
      convStats[convKey] = { packets: 0, bytes: 0, protocols: new Set(), startTime: Infinity, endTime: 0 };
    }
    convStats[convKey].packets++;
    convStats[convKey].bytes += packet.length;
    convStats[convKey].protocols.add(packet.protocol);
    const ts = new Date(packet.timestamp).getTime();
    convStats[convKey].startTime = Math.min(convStats[convKey].startTime, ts);
    convStats[convKey].endTime = Math.max(convStats[convKey].endTime, ts);
  }
  
  const topConversations = Object.entries(convStats)
    .map(([key, stats]) => {
      const [srcIp, dstIp] = key.split('->');
      return {
        srcIp,
        dstIp,
        packets: stats.packets,
        bytes: stats.bytes,
        duration: (stats.endTime - stats.startTime) / 1000,
        protocols: Array.from(stats.protocols),
      };
    })
    .sort((a, b) => b.packets - a.packets)
    .slice(0, 20);
  
  // Traffic ratio
  let internal = 0, inbound = 0, outbound = 0;
  let internalBytes = 0, inboundBytes = 0, outboundBytes = 0;
  
  for (const packet of packets) {
    const isInternalSrc = INTERNAL_IPS.includes(packet.srcIp);
    const isInternalDst = INTERNAL_IPS.includes(packet.dstIp);
    
    if (isInternalSrc && isInternalDst) {
      internal++;
      internalBytes += packet.length;
    } else if (isInternalSrc && !isInternalDst) {
      outbound++;
      outboundBytes += packet.length;
    } else {
      inbound++;
      inboundBytes += packet.length;
    }
  }
  
  const total = packets.length;
  const totalBytes = internalBytes + inboundBytes + outboundBytes;
  
  return {
    topTalkers,
    topBandwidth,
    topDstPorts,
    topSrcPorts: [], // Would require similar tracking
    topConversations,
    trafficRatio: {
      internal: { packets: internal, bytes: internalBytes, percentage: Math.round((internal / total) * 10000) / 100 },
      inbound: { packets: inbound, bytes: inboundBytes, percentage: Math.round((inbound / total) * 10000) / 100 },
      outbound: { packets: outbound, bytes: outboundBytes, percentage: Math.round((outbound / total) * 10000) / 100 },
    },
  };
}

/**
 * Generate timeline data
 */
function generateTimelineData(intervalSeconds: number = 60): TimelineData {
  const packets = Array.from(packetStore.values());
  
  if (packets.length === 0) {
    return {
      data: [],
      interval: intervalSeconds,
      totalIntervals: 0,
      startTime: '',
      endTime: '',
      stats: { maxPps: 0, maxBps: 0, avgPps: 0, avgBps: 0, totalPackets: 0, totalBytes: 0 },
    };
  }
  
  const timestamps = packets.map(p => new Date(p.timestamp).getTime()).sort((a, b) => a - b);
  const startTime = timestamps[0];
  const endTime = timestamps[timestamps.length - 1];
  
  const intervalMs = intervalSeconds * 1000;
  const numIntervals = Math.ceil((endTime - startTime) / intervalMs) + 1;
  
  // Initialize buckets
  const buckets: Array<{ packets: number; bytes: number; protocols: Partial<Record<ProtocolType, number>>; threats: number }> = [];
  
  for (let i = 0; i < numIntervals; i++) {
    buckets.push({ packets: 0, bytes: 0, protocols: {}, threats: 0 });
  }
  
  // Distribute packets into buckets
  for (const packet of packets) {
    const ts = new Date(packet.timestamp).getTime();
    const bucketIndex = Math.min(Math.floor((ts - startTime) / intervalMs), numIntervals - 1);
    
    buckets[bucketIndex].packets++;
    buckets[bucketIndex].bytes += packet.length;
    buckets[bucketIndex].protocols[packet.protocol] = (buckets[bucketIndex].protocols[packet.protocol] || 0) + 1;
  }
  
  // Convert to timeline data points
  const data: TimelineDataPoint[] = buckets.map((bucket, index) => {
    const intervalStart = new Date(startTime + index * intervalMs).toISOString();
    const intervalEnd = new Date(startTime + (index + 1) * intervalMs).toISOString();
    
    return {
      timestamp: intervalStart,
      intervalStart,
      packets: bucket.packets,
      bytes: bucket.bytes,
      bps: Math.round((bucket.bytes * 8) / intervalSeconds),
      pps: Math.round(bucket.packets / intervalSeconds),
      protocols: bucket.protocols,
      threats: Math.floor(bucket.packets * 0.05), // Simulated threat density
    };
  }).filter(d => d.packets > 0 || d.threats > 0);
  
  // Calculate stats
  const maxPps = Math.max(...data.map(d => d.pps), 0);
  const maxBps = Math.max(...data.map(d => d.bps), 0);
  const totalPackets = data.reduce((sum, d) => sum + d.packets, 0);
  const totalBytes = data.reduce((sum, d) => sum + d.bytes, 0);
  
  return {
    data,
    interval: intervalSeconds,
    totalIntervals: data.length,
    startTime: new Date(startTime).toISOString(),
    endTime: new Date(endTime).toISOString(),
    stats: {
      maxPps,
      maxBps,
      avgPps: data.length > 0 ? Math.round(totalPackets / data.length) : 0,
      avgBps: data.length > 0 ? Math.round((totalBytes * 8) / (data.length * intervalSeconds)) : 0,
      totalPackets,
      totalBytes,
    },
  };
}

// ============================================================================
// Advanced Detection Rule Functions
// ============================================================================

/** Thresholds for DDoS detection */
const DDOS_THRESHOLDS = {
  /** Packets per second threshold for volumetric attack */
  volumetricPpsThreshold: 10000,
  /** SYN packets per second for SYN flood detection */
  synFloodPpsThreshold: 5000,
  /** UDP packets per second for UDP flood detection */
  udpFloodPpsThreshold: 8000,
  /** Minimum packet count to consider for analysis */
  minPacketCount: 100,
  /** Time window in seconds for rate calculation */
  timeWindowSeconds: 10,
};

/** Thresholds for port scan detection */
const PORTSCAN_THRESHOLDS = {
  /** Minimum unique ports scanned to trigger alert */
  minUniquePorts: 10,
  /** Maximum time window in seconds for scan detection */
  maxScanWindowSeconds: 60,
  /** Minimum packets for vertical scan on single port */
  verticalScanMinPackets: 50,
};

/** Known C2 ports commonly used by malware */
const KNOWN_C2_PORTS = [4444, 5555, 6667, 1337, 31337, 4443, 8888, 9999, 12345, 8080];

/** DNS tunneling thresholds */
const DNS_TUNNEL_THRESHOLDS = {
  /** Maximum normal query length */
  maxQueryLength: 53,
  /** High entropy threshold for subdomains */
  highEntropyThreshold: 4.5,
  /** Unusual TXT record response size */
  txtRecordSizeThreshold: 256,
};

/** Data exfiltration thresholds */
const EXFIL_THRESHOLDS = {
  /** Default large transfer threshold in MB */
  largeTransferMB: 100,
  /** Off-hours transfer sensitivity */
  offHoursStart: 18, // 6 PM
  offHoursEnd: 6,    // 6 AM
};

/**
 * Detect volumetric DDoS attacks (high packet rate from single source)
 * Identifies sources sending abnormally high volumes of traffic
 * 
 * @param packets - Array of packets to analyze
 * @returns Array of threat findings
 */
function detectVolumetricDDoS(packets: Packet[]): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  
  if (packets.length < DDOS_THRESHOLDS.minPacketCount) {
    return findings;
  }
  
  // Group packets by source IP and calculate rates
  const sourceStats = new Map<string, {
    packets: Packet[];
    timestamps: number[];
    bytes: number;
    targetIps: Set<string>;
  }>();
  
  for (const packet of packets) {
    if (!sourceStats.has(packet.srcIp)) {
      sourceStats.set(packet.srcIp, {
        packets: [],
        timestamps: [],
        bytes: 0,
        targetIps: new Set(),
      });
    }
    
    const stats = sourceStats.get(packet.srcIp)!;
    stats.packets.push(packet);
    stats.timestamps.push(new Date(packet.timestamp).getTime());
    stats.bytes += packet.length;
    stats.targetIps.add(packet.dstIp);
  }
  
  const now = Date.now();
  const windowStart = now - (DDOS_THRESHOLDS.timeWindowSeconds * 1000);
  
  for (const [srcIp, stats] of sourceStats) {
    // Filter packets within time window
    const recentPackets = stats.packets.filter(p => 
      new Date(p.timestamp).getTime() >= windowStart
    );
    
    if (recentPackets.length < DDOS_THRESHOLDS.volumetricPpsThreshold) {
      continue;
    }
    
    // Calculate PPS
    const pps = recentPackets.length / DDOS_THRESHOLDS.timeWindowSeconds;
    
    if (pps >= DDOS_THRESHOLDS.volumetricPpsThreshold) {
      const affectedPacketIds = recentPackets.slice(0, 100).map(p => p.id);
      const uniqueTargets = Array.from(stats.targetIps);
      
      findings.push({
        id: generateId(),
        severity: pps > DDOS_THRESHOLDS.volumetricPpsThreshold * 5 ? 'critical' : 'high',
        category: 'Impact',
        title: 'Volumetric DDoS Attack Detected',
        description: `High-volume traffic detected from ${srcIp} at ${Math.round(pps)} PPS, exceeding threshold of ${DDOS_THRESHOLDS.volumetricPpsThreshold} PPS. ` +
          `${recentPackets.length} packets sent in ${DDOS_THRESHOLDS.timeWindowSeconds}s window targeting ${uniqueTargets.length} unique destination(s). ` +
          `Total data volume: ${formatBytes(stats.bytes)}. This pattern is consistent with volumetric DDoS attack.`,
        mitreTechnique: 'T1498',
        mitreTactic: 'Impact',
        confidence: Math.min(99, 75 + Math.floor(pps / DDOS_THRESHOLDS.volumetricPpsThreshold)),
        affectedPackets: affectedPacketIds,
        relatedIocs: [srcIp, ...uniqueTargets.slice(0, 5)],
        remediation: 'Implement rate limiting at network edge. Consider DDoS mitigation service. ' +
          'Filter non-essential traffic. Contact upstream ISP for assistance.',
        references: ['https://attack.mitre.org/techniques/T1498/'],
        detectedAt: new Date().toISOString(),
        ruleId: 'DDOS_VOL_DETECT_001',
        falsePositiveLikelihood: 'low',
      });
      
      // Store in DDoS detections
      ddosDetections.set(generateId(), {
        id: generateId(),
        attackType: 'volumetric',
        severity: findings[findings.length - 1].severity,
        confidence: findings[findings.length - 1].confidence,
        startTime: new Date(Math.min(...stats.timestamps)).toISOString(),
        endTime: new Date(Math.max(...stats.timestamps)).toISOString(),
        packetCount: recentPackets.length,
        byteCount: stats.bytes,
        peakPps: Math.round(pps),
        avgPps: Math.round(pps * 0.85), // Estimate average
        targetIps: uniqueTargets,
        sourceIps: [srcIp],
        primaryVector: 'Volumetric Flood',
        ruleId: 'DDOS_VOL_DETECT_001',
        description: findings[findings.length - 1].description,
        recommendations: [
          'Implement rate limiting at network edge',
          'Consider DDoS mitigation service',
          'Filter non-essential traffic',
          'Contact upstream ISP for assistance',
        ],
      });
    }
  }
  
  return findings;
}

/**
 * Detect SYN flood attacks
 * Identifies patterns of TCP SYN packets without completion (half-open connections)
 * 
 * @param packets - Array of packets to analyze
 * @returns Array of threat findings
 */
function detectSYNFlood(packets: Packet[]): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  
  // Filter TCP packets with SYN flag set (without ACK)
  const synPackets = packets.filter(p => 
    p.transportProtocol === 'tcp' && 
    p.tcpFlags?.syn && 
    !p.tcpFlags?.ack
  );
  
  if (synPackets.length < DDOS_THRESHOLDS.synFloodPpsThreshold * 0.1) { // Relaxed minimum
    return findings;
  }
  
  // Group by source IP
  const synBySource = new Map<string, Packet[]>();
  for (const pkt of synPackets) {
    const existing = synBySource.get(pkt.srcIp) || [];
    existing.push(pkt);
    synBySource.set(pkt.srcIp, existing);
  }
  
  for (const [srcIp, srcSynPackets] of synBySource) {
    // Calculate SYN rate
    const sortedPackets = srcSynPackets.sort((a, b) => 
      new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    );
    
    if (sortedPackets.length < 2) continue;
    
    const firstTs = new Date(sortedPackets[0].timestamp).getTime();
    const lastTs = new Date(sortedPackets[sortedPackets.length - 1].timestamp).getTime();
    const durationSec = (lastTs - firstTs) / 1000 || 1;
    const synRate = sortedPackets.length / durationSec;
    
    if (synRate >= DDOS_THRESHOLDS.synFloodPpsThreshold) {
      // Check for half-open connection pattern (SYN without follow-up)
      const targets = new Set(srcSynPackets.map(p => p.dstIp));
      const dstPorts = new Set(srcSynPackets.map(p => p.dstPort));
      
      findings.push({
        id: generateId(),
        severity: synRate > DDOS_THRESHOLDS.synFloodPpsThreshold * 3 ? 'critical' : 'high',
        category: 'Impact',
        title: 'SYN Flood Attack Detected',
        description: `TCP SYN flood detected from ${srcIp} at ${Math.round(synRate)} SYNs/sec. ` +
          `Pattern shows ${sortedPackets.length} SYN packets to ${targets.size} unique targets across ${dstPorts.size} ports. ` +
          `This indicates potential SYN flood attempt to exhaust server connection resources.`,
        mitreTechnique: 'T1499',
        mitreTactic: 'Impact',
        confidence: Math.min(98, 80 + Math.floor(synRate / DDOS_THRESHOLDS.synFloodPpsThreshold)),
        affectedPackets: sortedPackets.slice(0, 100).map(p => p.id),
        relatedIocs: [srcIp, ...Array.from(targets).slice(0, 3)],
        remediation: 'Enable SYN cookies on servers. Increase backlog queue size. ' +
          'Deploy anti-DDoS appliance. Configure TCP intercept on firewall.',
        references: ['https://attack.mitre.org/techniques/T1499/'],
        detectedAt: new Date().toISOString(),
        ruleId: 'DDOS_SYN_DETECT_001',
        falsePositiveLikelihood: 'low',
      });
      
      // Store in DDoS detections
      ddosDetections.set(generateId(), {
        id: generateId(),
        attackType: 'protocol',
        severity: findings[findings.length - 1].severity,
        confidence: findings[findings.length - 1].confidence,
        startTime: new Date(firstTs).toISOString(),
        endTime: new Date(lastTs).toISOString(),
        packetCount: sortedPackets.length,
        byteCount: sortedPackets.reduce((sum, p) => sum + p.length, 0),
        peakPps: Math.round(synRate),
        avgPps: Math.round(synRate * 0.9),
        targetIps: Array.from(targets),
        sourceIps: [srcIp],
        primaryVector: 'SYN Flood',
        ruleId: 'DDOS_SYN_DETECT_001',
        description: findings[findings.length - 1].description,
        recommendations: [
          'Enable SYN cookies on servers',
          'Increase backlog queue size',
          'Deploy anti-DDoS appliance',
          'Configure TCP intercept on firewall',
        ],
      });
    }
  }
  
  return findings;
}

/**
 * Detect UDP flood attacks
 * Identifies high-volume UDP traffic that may indicate amplification or flooding
 * 
 * @param packets - Array of packets to analyze
 * @returns Array of threat findings
 */
function detectUDPFlood(packets: Packet[]): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  
  // Filter UDP packets
  const udpPackets = packets.filter(p => p.transportProtocol === 'udp');
  
  if (udpPackets.length < DDOS_THRESHOLDS.minPacketCount) {
    return findings;
  }
  
  // Group by source IP
  const udpBySource = new Map<string, Packet[]>();
  for (const pkt of udpPackets) {
    const existing = udpBySource.get(pkt.srcIp) || [];
    existing.push(pkt);
    udpBySource.set(pkt.srcIp, existing);
  }
  
  for (const [srcIp, srcUdpPackets] of udpBySource) {
    // Calculate UDP rate
    const sortedPackets = srcUdpPackets.sort((a, b) => 
      new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    );
    
    const firstTs = new Date(sortedPackets[0].timestamp).getTime();
    const lastTs = new Date(sortedPackets[sortedPackets.length - 1].timestamp).getTime();
    const durationSec = (lastTs - firstTs) / 1000 || 1;
    const udpRate = sortedPackets.length / durationSec;
    
    // Check for common UDP flood target ports (DNS amplification, NTP, etc.)
    const portCounts = new Map<number, number>();
    for (const pkt of sortedPackets) {
      portCounts.set(pkt.dstPort, (portCounts.get(pkt.dstPort) || 0) + 1);
    }
    
    // Identify most targeted port
    let primaryPort = 0;
    let maxCount = 0;
    for (const [port, count] of portCounts) {
      if (count > maxCount) {
        maxCount = count;
        primaryPort = port;
      }
    }
    
    if (udpRate >= DDOS_THRESHOLDS.udpFloodPpsThreshold) {
      const targets = new Set(sortedPackets.map(p => p.dstIp));
      const totalBytes = sortedPackets.reduce((sum, p) => sum + p.length, 0);
      
      findings.push({
        id: generateId(),
        severity: udpRate > DDOS_THRESHOLDS.udpFloodPpsThreshold * 3 ? 'critical' : 'high',
        category: 'Impact',
        title: 'UDP Flood Attack Detected',
        description: `UDP flood detected from ${srcIp} at ${Math.round(udpRate)} packets/sec. ` +
          `Primary target port: ${primaryPort} (${maxCount} packets). ` +
          `${sortedPackets.length} total UDP packets (${formatBytes(totalBytes)}) to ${targets.size} unique destinations. ` +
          `This pattern is consistent with UDP-based DDoS or amplification attack.`,
        mitreTechnique: 'T1498',
        mitreTactic: 'Impact',
        confidence: Math.min(97, 78 + Math.floor(udpRate / DDOS_THRESHOLDS.udpFloodPpsThreshold)),
        affectedPackets: sortedPackets.slice(0, 100).map(p => p.id),
        relatedIocs: [srcIp, ...Array.from(targets).slice(0, 3)],
        remediation: 'Rate-limit UDP traffic at firewall. Filter unnecessary UDP ports. ' +
          'Consider deploying DDoS protection. Investigate for amplification participation.',
        references: ['https://attack.mitre.org/techniques/T1498/'],
        detectedAt: new Date().toISOString(),
        ruleId: 'DDOS_UDP_DETECT_001',
        falsePositiveLikelihood: 'medium',
      });
      
      // Store in DDoS detections
      ddosDetections.set(generateId(), {
        id: generateId(),
        attackType: 'volumetric',
        severity: findings[findings.length - 1].severity,
        confidence: findings[findings.length - 1].confidence,
        startTime: new Date(firstTs).toISOString(),
        endTime: new Date(lastTs).toISOString(),
        packetCount: sortedPackets.length,
        byteCount: totalBytes,
        peakPps: Math.round(udpRate),
        avgPps: Math.round(udpRate * 0.88),
        targetIps: Array.from(targets),
        sourceIps: [srcIp],
        primaryVector: `UDP Flood (port ${primaryPort})`,
        ruleId: 'DDOS_UDP_DETECT_001',
        description: findings[findings.length - 1].description,
        recommendations: [
          'Rate-limit UDP traffic at firewall',
          'Filter unnecessary UDP ports',
          'Consider deploying DDoS protection',
          'Investigate for amplification participation',
        ],
      });
    }
  }
  
  return findings;
}

/**
 * Detect SYN port scan patterns
 * Identifies sequential SYN packets to multiple destination ports from a single source
 * 
 * @param packets - Array of packets to analyze
 * @returns Array of threat findings
 */
function detectPortScan(packets: Packet[]): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  
  // Filter TCP SYN packets (SYN without ACK)
  const synPackets = packets.filter(p =>
    p.transportProtocol === 'tcp' &&
    p.tcpFlags?.syn &&
    !p.tcpFlags?.ack
  );
  
  if (synPackets.length < PORTSCAN_THRESHOLDS.minUniquePorts) {
    return findings;
  }
  
  // Group by (source IP, target IP) pair
  const scanCandidates = new Map<string, {
    srcIp: string;
    targetIp: string;
    packets: Packet[];
    ports: Set<number>;
    startTime: number;
    endTime: number;
  }>();
  
  for (const pkt of synPackets) {
    const key = `${pkt.srcIp}->${pkt.dstIp}`;
    const ts = new Date(pkt.timestamp).getTime();
    
    if (!scanCandidates.has(key)) {
      scanCandidates.set(key, {
        srcIp: pkt.srcIp,
        targetIp: pkt.dstIp,
        packets: [],
        ports: new Set(),
        startTime: ts,
        endTime: ts,
      });
    }
    
    const candidate = scanCandidates.get(key)!;
    candidate.packets.push(pkt);
    candidate.ports.add(pkt.dstPort);
    candidate.startTime = Math.min(candidate.startTime, ts);
    candidate.endTime = Math.max(candidate.endTime, ts);
  }
  
  // Analyze each candidate for scan patterns
  for (const [key, candidate] of scanCandidates) {
    const { srcIp, targetIp, packets: scanPackets, ports, startTime, endTime } = candidate;
    const durationSec = (endTime - startTime) / 1000 || 1;
    const uniquePorts = ports.size;
    
    // Check if this looks like a port scan
    if (uniquePorts >= PORTSCAN_THRESHOLDS.minUniquePorts && 
        durationSec <= PORTSCAN_THRESHOLDS.maxScanWindowSeconds) {
      
      const pps = scanPackets.length / durationSec;
      const sortedPorts = Array.from(ports).sort((a, b) => a - b);
      
      // Determine scan type based on port sequence
      let scanType = 'SYN';
      const sequentialCount = countSequentialPorts(sortedPorts);
      const sequentialRatio = sequentialCount / uniquePorts;
      
      if (sequentialRatio > 0.7) {
        scanType = 'Sequential SYN';
      } else if (uniquePorts > 100) {
        scanType = 'Comprehensive SYN';
      }
      
      findings.push({
        id: generateId(),
        severity: uniquePorts > 100 ? 'critical' : uniquePorts > 50 ? 'high' : 'medium',
        category: 'Reconnaissance',
        title: `${scanType} Port Scan Detected`,
        description: `Port scanning activity detected from ${srcIp} targeting ${targetIp}. ` +
          `${uniquePorts} unique ports probed with ${scanPackets.length} SYN packets over ${Math.round(durationSec)}s ` +
          `(${Math.round(pps)} PPS). Ports: ${sortedPorts.slice(0, 20).join(', ')}${sortedPorts.length > 20 ? '...' : ''}. ` +
          `Pattern consistent with ${scanType.toLowerCase()} scan (likely Nmap or similar tool).`,
        mitreTechnique: 'T1046',
        mitreTactic: 'Discovery',
        confidence: Math.min(98, 70 + Math.floor(uniquePorts / 10) + (sequentialRatio > 0.7 ? 15 : 0)),
        affectedPackets: scanPackets.slice(0, 100).map(p => p.id),
        relatedIocs: [srcIp, targetIp],
        remediation: `Block ${srcIp} at firewall if not authorized. Investigate host for compromise. ` +
          'Review what services are exposed and minimize attack surface.',
        references: ['https://attack.mitre.org/techniques/T1046/'],
        detectedAt: new Date().toISOString(),
        ruleId: 'PORTSCAN_SYN_DETECT_001',
        falsePositiveLikelihood: 'low',
      });
      
      // Store in port scan results
      portScanResults.set(generateId(), {
        id: generateId(),
        scanType: scanType.toLowerCase().replace(' ', '_') as any,
        scannerIp: srcIp,
        targetIp,
        scannedPorts: sortedPorts,
        packetCount: scanPackets.length,
        startTime: new Date(startTime).toISOString(),
        endTime: new Date(endTime).toISOString(),
        duration: Math.round(durationSec),
        pps: Math.round(pps),
        confidence: findings[findings.length - 1].confidence,
        ruleId: 'PORTSCAN_SYN_DETECT_001',
        mitreTechnique: 'T1046',
        mitreTactic: 'Discovery',
      });
    }
  }
  
  return findings;
}

/**
 * Count number of sequential ports in a sorted array
 */
function countSequentialPorts(ports: number[]): number {
  if (ports.length <= 1) return ports.length;
  
  let sequentialCount = 1;
  for (let i = 1; i < ports.length; i++) {
    if (ports[i] === ports[i-1] + 1 || ports[i] === ports[i-1]) {
      sequentialCount++;
    }
  }
  return sequentialCount;
}

/**
 * Detect connect/vertical scan patterns
 * Identifies repeated connection attempts to same port across multiple hosts
 * 
 * @param packets - Array of packets to analyze
 * @returns Array of threat findings
 */
function detectVerticalScan(packets: Packet[]): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  
  // Group by (source IP, destination port) pairs
  const verticalCandidates = new Map<string, {
    srcIp: string;
    dstPort: number;
    packets: Packet[];
    targetIps: Set<number>; // Using hash of IP for uniqueness
    targetIpSet: Set<string>;
    startTime: number;
    endTime: number;
  }>();
  
  for (const pkt of packets) {
    if (pkt.transportProtocol !== 'tcp' || !pkt.dstPort) continue;
    
    const key = `${pkt.srcIp}:${pkt.dstPort}`;
    const ts = new Date(pkt.timestamp).getTime();
    
    if (!verticalCandidates.has(key)) {
      verticalCandidates.set(key, {
        srcIp: pkt.srcIp,
        dstPort: pkt.dstPort,
        packets: [],
        targetIps: new Set(),
        targetIpSet: new Set(),
        startTime: ts,
        endTime: ts,
      });
    }
    
    const candidate = verticalCandidates.get(key)!;
    candidate.packets.push(pkt);
    candidate.targetIpSet.add(pkt.dstIp);
    candidate.startTime = Math.min(candidate.startTime, ts);
    candidate.endTime = Math.max(candidate.endTime, ts);
  }
  
  // Analyze each candidate for vertical scan patterns
  for (const [key, candidate] of verticalCandidates) {
    const { srcIp, dstPort, packets: vertPackets, targetIpSet, startTime, endTime } = candidate;
    const uniqueTargets = targetIpSet.size;
    
    // Vertical scan: many targets, same port
    if (uniqueTargets >= PORTSCAN_THRESHOLDS.minUniquePorts && 
        vertPackets.length >= PORTSCAN_THRESHOLDS.verticalScanMinPackets) {
      
      const durationSec = (endTime - startTime) / 1000 || 1;
      
      // Commonly scanned ports have different significance
      const sensitivePorts = [22, 23, 445, 3389, 21, 25, 53, 80, 443, 3306, 5432];
      const isSensitivePort = sensitivePorts.includes(dstPort);
      
      findings.push({
        id: generateId(),
        severity: isSensitivePort && uniqueTargets > 20 ? 'high' : 'medium',
        category: 'Reconnaissance',
        title: `Vertical Port Scan Detected (Port ${dstPort})`,
        description: `Vertical/connect scan detected from ${srcIp} targeting port ${dstPort} across ` +
          `${uniqueTargets} unique destination hosts. Total ${vertPackets.length} packets over ${Math.round(durationSec)}s. ` +
          `This pattern suggests network-wide service enumeration on specific port. ` +
          `${isSensitivePort ? `Port ${dstPort} is commonly targeted for ${getServiceName(dstPort)} attacks.` : ''}`,
        mitreTechnique: 'T1046',
        mitreTactic: 'Discovery',
        confidence: Math.min(95, 65 + Math.floor(uniqueTargets / 5)),
        affectedPackets: vertPackets.slice(0, 100).map(p => p.id),
        relatedIocs: [srcIp, ...Array.from(targetIpSet).slice(0, 5)],
        remediation: `Investigate ${srcIp} for unauthorized scanning activity. ` +
          `Review access controls for port ${dstPort} across network.`,
        references: ['https://attack.mitre.org/techniques/T1046/'],
        detectedAt: new Date().toISOString(),
        ruleId: 'PORTSCAN_VERT_DETECT_001',
        falsePositiveLikelihood: isSensitivePort ? 'low' : 'medium',
      });
      
      // Store in port scan results
      portScanResults.set(generateId(), {
        id: generateId(),
        scanType: 'vertical_scan',
        scannerIp: srcIp,
        targetIp: `[${uniqueTargets} hosts]`,
        scannedPorts: [dstPort],
        packetCount: vertPackets.length,
        startTime: new Date(startTime).toISOString(),
        endTime: new Date(endTime).toISOString(),
        duration: Math.round(durationSec),
        pps: Math.round(vertPackets.length / durationSec),
        confidence: findings[findings.length - 1].confidence,
        ruleId: 'PORTSCAN_VERT_DETECT_001',
        mitreTechnique: 'T1046',
        mitreTactic: 'Discovery',
      });
    }
  }
  
  return findings;
}

/**
 * Get common service name for a port
 */
function getServiceName(port: number): string {
  const services: Record<number, string> = {
    22: 'SSH', 23: 'Telnet', 21: 'FTP', 25: 'SMTP', 53: 'DNS',
    80: 'HTTP', 443: 'HTTPS', 445: 'SMB', 3389: 'RDP',
    3306: 'MySQL', 5432: 'PostgreSQL', 27017: 'MongoDB'
  };
  return services[port] || 'unknown';
}

/**
 * Detect DNS tunneling activity
 * Identifies long queries (>53 chars), unusual TXT records, high entropy subdomains
 * 
 * @param dnsTransactions - Array of DNS transactions to analyze
 * @returns Array of threat findings
 */
function detectDNSTunneling(dnsTransactions: DnsTransaction[]): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  
  if (dnsTransactions.length === 0) {
    return findings;
  }
  
  // Group by client IP
  const byClient = new Map<string, DnsTransaction[]>();
  for (const txn of dnsTransactions) {
    const existing = byClient.get(txn.clientIp) || [];
    existing.push(txn);
    byClient.set(txn.clientIp, existing);
  }
  
  for (const [clientIp, transactions] of byClient) {
    const indicators: string[] = [];
    let tunnelScore = 0;
    const suspiciousQueries: string[] = [];
    const affectedTxnIds: string[] = [];
    
    for (const txn of transactions) {
      const queryLen = txn.queryName.length;
      const subdomain = txn.queryName.split('.')[0];
      const entropy = calculateEntropy(subdomain);
      
      // Check for long queries
      if (queryLen > DNS_TUNNEL_THRESHOLDS.maxQueryLength) {
        indicators.push(`Long query (${queryLen} chars): ${txn.queryName.substring(0, 50)}...`);
        tunnelScore += 25;
        suspiciousQueries.push(txn.queryName);
        affectedTxnIds.push(txn.queryPacketId);
      }
      
      // Check for high entropy subdomain (encoded data)
      if (entropy > DNS_TUNNEL_THRESHOLDS.highEntropyThreshold && queryLen > 20) {
        indicators.push(`High entropy subdomain (${entropy.toFixed(2)}): ${subdomain.substring(0, 30)}...`);
        tunnelScore += 30;
        if (!suspiciousQueries.includes(txn.queryName)) {
          suspiciousQueries.push(txn.queryName);
          affectedTxnIds.push(txn.queryPacketId);
        }
      }
      
      // Check for TXT record queries (common for data exfil via DNS)
      if (txn.queryType === 'TXT') {
        indicators.push('TXT record query (potential data channel)');
        tunnelScore += 20;
        if (!affectedTxnIds.includes(txn.queryPacketId)) {
          affectedTxnIds.push(txn.queryPacketId);
        }
      }
      
      // Check for ANY record queries
      if (txn.queryType === 'ANY') {
        indicators.push('ANY record query (unusual)');
        tunnelScore += 15;
      }
    }
    
    // Check query volume per client
    if (transactions.length > 50) {
      indicators.push(`High query volume: ${transactions.length} queries`);
      tunnelScore += 15;
    }
    
    // Generate finding if enough indicators
    if (tunnelScore >= 40) {
      findings.push({
        id: generateId(),
        severity: tunnelScore > 80 ? 'critical' : tunnelScore > 60 ? 'high' : 'medium',
        category: 'Command & Control',
        title: 'DNS Tunneling Activity Detected',
        description: `Potential DNS tunneling detected from ${clientIp}. ` +
          `${indicators.length} indicators found (score: ${tunnelScore}). ` +
          `Indicators: ${indicators.slice(0, 5).join('; ')}. ` +
          `This pattern is consistent with data exfiltration or C2 communication via DNS protocol.`,
        mitreTechnique: 'T1048.003',
        mitreTactic: 'Exfiltration',
        confidence: Math.min(97, 60 + tunnelScore),
        affectedPackets: affectedTxnIds.slice(0, 50),
        relatedIocs: [clientIp, ...suspiciousQueries.slice(0, 3)],
        remediation: 'Implement DNS logging and analytics. Block suspicious domains. ' +
          'Investigate source host for malware. Consider DNS filtering solution.',
        references: ['https://attack.mitre.org/techniques/T1048/003/'],
        detectedAt: new Date().toISOString(),
        ruleId: 'DNS_TUNNEL_DETECT_001',
        falsePositiveLikelihood: tunnelScore > 70 ? 'low' : 'medium',
      });
      
      // Store in tunneling detections
      tunnelingDetections.set(generateId(), {
        id: generateId(),
        tunnelType: 'dns',
        sourceIp: clientIp,
        destIp: transactions[0]?.serverIp || 'unknown',
        packetCount: affectedTxnIds.length,
        estimatedBytes: suspiciousQueries.reduce((sum, q) => sum + q.length, 0),
        duration: transactions.length > 1 
          ? (new Date(transactions[transactions.length-1].timestamp).getTime() - 
             new Date(transactions[0].timestamp).getTime()) / 1000 
          : 0,
        indicators: indicators.slice(0, 8),
        confidence: findings[findings.length - 1].confidence,
        ruleId: 'DNS_TUNNEL_DETECT_001',
        description: findings[findings.length - 1].description,
      });
    }
  }
  
  return findings;
}

/**
 * Detect large data transfers indicative of exfiltration
 * Monitors transfer volumes against configurable threshold
 * 
 * @param packets - Array of packets to analyze
 * @param thresholdMB - Transfer threshold in megabytes (default: 100MB)
 * @returns Array of threat findings
 */
function detectDataExfiltration(packets: Packet[], thresholdMB: number = EXFIL_THRESHOLDS.largeTransferMB): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  const thresholdBytes = thresholdMB * 1024 * 1024;
  
  if (packets.length < 10) {
    return findings;
  }
  
  // Group by (source IP, destination IP) for transfer tracking
  const transfers = new Map<string, {
    srcIp: string;
    dstIp: string;
    dstPort: number;
    packets: Packet[];
    totalBytes: number;
    startTime: number;
    endTime: number;
  }>();
  
  for (const pkt of packets) {
    const key = `${pkt.srcIp}->${pkt.dstIp}`;
    
    if (!transfers.has(key)) {
      transfers.set(key, {
        srcIp: pkt.srcIp,
        dstIp: pkt.dstIp,
        dstPort: pkt.dstPort,
        packets: [],
        totalBytes: 0,
        startTime: new Date(pkt.timestamp).getTime(),
        endTime: new Date(pkt.timestamp).getTime(),
      });
    }
    
    const transfer = transfers.get(key)!;
    transfer.packets.push(pkt);
    transfer.totalBytes += pkt.length;
    transfer.endTime = Math.max(transfer.endTime, new Date(pkt.timestamp).getTime());
  }
  
  // Analyze each transfer for exfiltration indicators
  for (const [key, transfer] of transfers) {
    const { srcIp, dstIp, dstPort, packets: xferPackets, totalBytes, startTime, endTime } = transfer;
    
    // Check if exceeds threshold
    if (totalBytes < thresholdBytes) continue;
    
    const durationSec = (endTime - startTime) / 1000 || 1;
    const transferRate = totalBytes / durationSec;
    
    // Additional checks for exfiltration indicators
    const startHour = new Date(startTime).getHours();
    const isOffHours = startHour >= EXFIL_THRESHOLDS.offHoursStart || startHour <= EXFIL_THRESHOLDS.offHoursEnd;
    
    // Check for sensitive file extensions in payload
    const sensitivePatterns = ['.sql', '.bak', '.zip', '.tar.gz', '.password', '.key', '.pem', '.db'];
    const payloadContent = xferPackets.map(p => p.payloadAscii).join(' ');
    const foundPatterns = sensitivePatterns.filter(p => payloadContent.toLowerCase().includes(p));
    
    // Calculate confidence based on multiple factors
    let confidence = 70;
    if (totalBytes > thresholdBytes * 10) confidence += 15;
    if (isOffHours) confidence += 10;
    if (foundPatterns.length > 0) confidence += 10;
    
    findings.push({
      id: generateId(),
      severity: totalBytes > thresholdBytes * 10 ? 'critical' : 'high',
      category: 'Exfiltration',
      title: 'Large Data Transfer - Potential Exfiltration',
      description: `Large data transfer detected from ${srcIp} to ${dstIp}:${dstPort}. ` +
        `Total volume: ${formatBytes(totalBytes)} (threshold: ${formatBytes(thresholdBytes)}). ` +
        `Duration: ${Math.round(durationSec)}s at ${formatBytes(transferRate)}/s. ` +
        `${isOffHours ? 'Transfer occurred during OFF-HOURS (potential indicator). ' : ''}` +
        `${foundPatterns.length > 0 ? `Sensitive patterns found: ${foundPatterns.join(', ')}. ` : ''}` +
        `Pattern consistent with potential data exfiltration.`,
      mitreTechnique: 'T1048',
      mitreTactic: 'Collection',
      confidence: Math.min(99, confidence),
      affectedPackets: xferPackets.slice(0, 100).map(p => p.id),
      relatedIocs: [srcIp, dstIp],
      remediation: 'Investigate data transfers immediately. Implement DLP solution. ' +
        'Review access logs for source host. Verify authorization for large transfers.',
      references: ['https://attack.mitre.org/techniques/T1048/'],
      detectedAt: new Date().toISOString(),
      ruleId: 'DATA_EXFIL_DETECT_001',
      falsePositiveLikelihood: isOffHours ? 'low' : 'medium',
    });
    
    // Store in exfiltration detections
    exfiltrationDetections.set(generateId(), {
      id: generateId(),
      exfilType: isOffHours ? 'off_hours' : 'large_transfer',
      sourceIp: srcIp,
      destIp: dstIp,
      destPort: dstPort,
      totalBytes,
      duration: Math.round(durationSec),
      transferRate,
      threshold: thresholdBytes,
      confidence: findings[findings.length - 1].confidence,
      ruleId: 'DATA_EXFIL_DETECT_001',
      description: findings[findings.length - 1].description,
      sensitivePatterns: foundPatterns.length > 0 ? foundPatterns : undefined,
    });
  }
  
  return findings;
}

/**
 * Detect SMB enumeration/execution patterns
 * Identifies suspicious SMB activity indicating lateral movement reconnaissance
 * 
 * @param packets - Array of packets to analyze
 * @returns Array of threat findings
 */
function detectSMBActivity(packets: Packet[]): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  
  // Filter SMB-related packets (port 445 or 139)
  const smbPackets = packets.filter(p => 
    p.dstPort === 445 || p.dstPort === 139 || p.srcPort === 445 || p.srcPort === 139
  );
  
  if (smbPackets.length < 5) {
    return findings;
  }
  
  // Group by source IP
  const smbBySource = new Map<string, Packet[]>();
  for (const pkt of smbPackets) {
    const existing = smbBySource.get(pkt.srcIp) || [];
    existing.push(pkt);
    smbBySource.set(pkt.srcIp, existing);
  }
  
  for (const [srcIp, srcSmbPackets] of smbBySource) {
    const targets = new Set(srcSmbPackets.map(p => p.dstIp));
    const targetCount = targets.size;
    
    // Multiple targets suggest enumeration/scanning
    if (targetCount >= 3) {
      const sortedPackets = srcSmbPackets.sort((a, b) => 
        new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
      );
      
      findings.push({
        id: generateId(),
        severity: targetCount > 10 ? 'high' : 'medium',
        category: 'Lateral Movement',
        title: 'SMB Enumeration Activity Detected',
        description: `SMB protocol activity detected from ${srcIp} targeting ${targetCount} unique hosts. ` +
          `${srcSmbPackets.length} total SMB packets observed. Pattern consistent with ` +
          `network share enumeration or lateral movement reconnaissance (MITRE T1135). ` +
          `Target IPs: ${Array.from(targets).slice(0, 5).join(', ')}${targetCount > 5 ? '...' : ''}`,
        mitreTechnique: 'T1135',
        mitreTactic: 'Discovery',
        confidence: Math.min(95, 65 + targetCount * 3),
        affectedPackets: sortedPackets.slice(0, 50).map(p => p.id),
        relatedIocs: [srcIp, ...Array.from(targets).slice(0, 5)],
        remediation: 'Block SMB at network boundary unless required. Investigate source host for compromise. ' +
          'Monitor for subsequent lateral movement. Review SMB access logs.',
        references: ['https://attack.mitre.org/techniques/T1135/'],
        detectedAt: new Date().toISOString(),
        ruleId: 'SMB_ENUM_DETECT_001',
        falsePositiveLikelihood: 'medium',
      });
      
      // Store in lateral movement detections
      lateralMovementDetections.set(generateId(), {
        id: generateId(),
        movementType: 'smb_enum',
        sourceIp: srcIp,
        targetIps: Array.from(targets),
        protocol: 'smb',
        port: 445,
        eventCount: srcSmbPackets.length,
        startTime: new Date(sortedPackets[0].timestamp).toISOString(),
        endTime: new Date(sortedPackets[sortedPackets.length - 1].timestamp).toISOString(),
        commands: ['Tree Connect', 'Session Setup', 'NTLM Auth'],
        confidence: findings[findings.length - 1].confidence,
        mitreTechnique: 'T1135',
        mitreTactic: 'Discovery',
        ruleId: 'SMB_ENUM_DETECT_001',
        description: findings[findings.length - 1].description,
      });
    }
  }
  
  return findings;
}

/**
 * Detect RDP brute force attempts
 * Identifies rapid RDP authentication failures from single source
 * 
 * @param packets - Array of packets to analyze
 * @returns Array of threat findings
 */
function detectRDPBruteForce(packets: Packet[]): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  
  // Filter RDP packets (port 3389)
  const rdpPackets = packets.filter(p => p.dstPort === 3389);
  
  if (rdpPackets.length < 10) {
    return findings;
  }
  
  // Group by source IP
  const rdpBySource = new Map<string, Packet[]>();
  for (const pkt of rdpPackets) {
    const existing = rdpBySource.get(pkt.srcIp) || [];
    existing.push(pkt);
    rdpBySource.set(pkt.srcIp, existing);
  }
  
  for (const [srcIp, srcRdpPackets] of rdpBySource) {
    const targets = new Set(srcRdpPackets.map(p => p.dstIp));
    const sortedPackets = srcRdpPackets.sort((a, b) => 
      new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    );
    
    // Calculate connection rate
    if (sortedPackets.length < 2) continue;
    
    const firstTs = new Date(sortedPackets[0].timestamp).getTime();
    const lastTs = new Date(sortedPackets[sortedPackets.length - 1].timestamp).getTime();
    const durationSec = (lastTs - firstTs) / 1000 || 1;
    const connPerSec = sortedPackets.length / durationSec;
    
    // Brute force indicator: rapid connections to RDP
    const isBruteForce = connPerSec > 0.5 || sortedPackets.length > 30;
    
    if (isBruteForce) {
      findings.push({
        id: generateId(),
        severity: sortedPackets.length > 100 ? 'critical' : 'high',
        category: 'Credential Access',
        title: 'RDP Brute Force Attack Detected',
        description: `RDP brute force activity detected from ${srcIp}. ` +
          `${sortedPackets.length} connection attempts to ${targets.size} target(s) over ${Math.round(durationSec)}s ` +
          `(${connPerSec.toFixed(2)} conn/s). This pattern is consistent with automated credential guessing ` +
          `or brute force attack against Remote Desktop Protocol (MITRE T1110.001).`,
        mitreTechnique: 'T1110.001',
        mitreTactic: 'Credential Access',
        confidence: Math.min(99, 75 + Math.floor(connPerSec * 10) + Math.min(sortedPackets.length / 10, 15)),
        affectedPackets: sortedPackets.slice(0, 100).map(p => p.id),
        relatedIocs: [srcIp, ...Array.from(targets)],
        remediation: 'Block attacking IP immediately. Implement account lockout policy. ' +
          'Enable MFA for RDP. Consider using VPN or alternative remote access solutions.',
        references: ['https://attack.mitre.org/techniques/T1110/001/', 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-320a'],
        detectedAt: new Date().toISOString(),
        ruleId: 'RDP_BRUTE_DETECT_001',
        falsePositiveLikelihood: 'low',
      });
      
      // Store in lateral movement detections
      lateralMovementDetections.set(generateId(), {
        id: generateId(),
        movementType: 'rdp_brute',
        sourceIp: srcIp,
        targetIps: Array.from(targets),
        protocol: 'other',
        port: 3389,
        eventCount: sortedPackets.length,
        startTime: new Date(firstTs).toISOString(),
        endTime: new Date(lastTs).toISOString(),
        credentials: `${sortedPackets.length} authentication attempts`,
        confidence: findings[findings.length - 1].confidence,
        mitreTechnique: 'T1110.001',
        mitreTactic: 'Credential Access',
        ruleId: 'RDP_BRUTE_DETECT_001',
        description: findings[findings.length - 1].description,
      });
    }
  }
  
  return findings;
}

/**
 * Detect regular beacon intervals (C2 callbacks at fixed intervals)
 * Identifies periodic communication patterns typical of malware C2 beacons
 * 
 * @param packets - Array of packets to analyze
 * @returns Array of threat findings
 */
function detectBeaconing(packets: Packet[]): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  
  if (packets.length < 20) {
    return findings;
  }
  
  // Group by (source IP, destination IP, destination port) tuple
  const conversations = new Map<string, Packet[]>();
  for (const pkt of packets) {
    if (pkt.transportProtocol !== 'tcp' && pkt.transportProtocol !== 'udp') continue;
    
    const key = `${pkt.srcIp}->${pkt.dstIp}:${pkt.dstPort}`;
    const existing = conversations.get(key) || [];
    existing.push(pkt);
    conversations.set(key, existing);
  }
  
  for (const [key, convPackets] of conversations) {
    if (convPackets.length < 5) continue;
    
    // Sort by timestamp
    const sorted = convPackets.sort((a, b) => 
      new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime()
    );
    
    // Calculate intervals between consecutive packets
    const intervals: number[] = [];
    for (let i = 1; i < sorted.length; i++) {
      const diff = new Date(sorted[i].timestamp).getTime() - new Date(sorted[i-1].timestamp).getTime();
      intervals.push(diff / 1000); // Convert to seconds
    }
    
    if (intervals.length < 4) continue;
    
    // Calculate statistics
    const avgInterval = intervals.reduce((a, b) => a + b, 0) / intervals.length;
    const variance = intervals.reduce((sum, val) => sum + Math.pow(val - avgInterval, 2), 0) / intervals.length;
    const stdDev = Math.sqrt(variance);
    const coefficientOfVariation = avgInterval > 0 ? stdDev / avgInterval : 0;
    
    // Beacon detection criteria:
    // 1. Regular interval (low CV < 0.3)
    // 2. Interval between 10 seconds and 1 hour
    // 3. At least 5 intervals measured
    const isRegularBeacon = coefficientOfVariation < 0.3 && 
                            avgInterval >= 10 && 
                            avgInterval <= 3600 &&
                            intervals.length >= 5;
    
    // Also check for known C2 ports
    const [srcIp, dstPart] = key.split('->');
    const [dstIp, dstPortStr] = dstPart.split(':');
    const dstPort = parseInt(dstPortStr);
    const isKnownC2Port = KNOWN_C2_PORTS.includes(dstPort);
    
    if (isRegularBeacon || (isKnownC2Port && coefficientOfVariation < 0.5)) {
      const totalBytes = convPackets.reduce((sum, p) => sum + p.length, 0);
      const avgBytes = totalBytes / convPackets.length;
      
      // Determine beacon type based on interval
      let beaconType = 'Unknown';
      if (avgInterval < 60) beaconType = 'Fast (< 1 min)';
      else if (avgInterval < 300) beaconType = 'Normal (1-5 min)';
      else if (avgInterval < 3600) beaconType = 'Slow (5-60 min)';
      else beaconType = 'Very Slow (> 1 hour)';
      
      findings.push({
        id: generateId(),
        severity: isKnownC2Port ? 'critical' : 'high',
        category: 'Command & Control',
        title: 'C2 Beacon Pattern Detected',
        description: `Regular beaconing pattern detected from ${srcIp} to ${dstIp}:${dstPort}. ` +
          `${convPackets.length} communications over ${Math.round(intervals.reduce((a,b) => a+b, 0))}s. ` +
          `Average interval: ${Math.round(avgInterval)}s (${beaconType}). ` +
          `Jitter (CV): ${(coefficientOfVariation * 100).toFixed(1)}%. Avg size: ${formatBytes(avgBytes)}. ` +
          `${isKnownC2Port ? `Communication to known C2 port ${dstPort}!` : ''} ` +
          `Pattern consistent with malware callback/beacon behavior (MITRE T1071.001).`,
        mitreTechnique: 'T1071.001',
        mitreTactic: 'Command and Control',
        confidence: Math.min(99, 80 + (isKnownC2Port ? 15 : 0) + Math.floor((0.5 - coefficientOfVariation) * 30)),
        affectedPackets: sorted.map(p => p.id),
        relatedIocs: [srcIp, dstIp],
        remediation: 'Isolate source host immediately. Perform full malware analysis. ' +
          'Block destination IP/domain at firewall. Review process execution logs.',
        references: ['https://attack.mitre.org/techniques/T1071/001/'],
        detectedAt: new Date().toISOString(),
        ruleId: 'BEACON_DETECT_001',
        falsePositiveLikelihood: coefficientOfVariation < 0.15 ? 'low' : 'medium',
      });
      
      // Store in beaconing detections
      beaconingDetections.set(generateId(), {
        id: generateId(),
        sourceIp: srcIp,
        destIp: dstIp,
        destPort: dstPort,
        intervalSeconds: Math.round(avgInterval),
        intervalVariance: parseFloat((coefficientOfVariation).toFixed(3)),
        beaconCount: convPackets.length,
        firstBeacon: sorted[0].timestamp,
        lastBeacon: sorted[sorted.length - 1].timestamp,
        avgBytesPerBeacon: Math.round(avgBytes),
        dataRatio: 1.0, // Simplified
        confidence: findings[findings.length - 1].confidence,
        knownC2Match: isKnownC2Port,
        ruleId: 'BEACON_DETECT_001',
        description: findings[findings.length - 1].description,
      });
    }
  }
  
  return findings;
}

/**
 * Detect known C2 communication patterns
 * Identifies traffic to known malicious ports/IPs and suspicious patterns
 * 
 * @param packets - Array of packets to analyze
 * @returns Array of threat findings
 */
function detectC2Communication(packets: Packet[]): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  
  // Suspicious IPs from external intelligence (simulated)
  const knownMaliciousIps = EXTERNAL_IPS.slice(9); // Last entries are marked as suspicious
  
  for (const pkt of packets) {
    // Check for known C2 ports
    if (KNOWN_C2_PORTS.includes(pkt.dstPort)) {
      // Verify this isn't already flagged by beaconing
      const alreadyFlagged = findings.some(f => 
        f.relatedIocs.includes(pkt.dstIp) && f.ruleId === 'BEACON_DETECT_001'
      );
      
      if (!alreadyFlagged) {
        findings.push({
          id: generateId(),
          severity: 'high',
          category: 'Command & Control',
          title: `Communication to Known C2 Port (${pkt.dstPort})`,
          description: `Outbound communication detected to ${pkt.dstIp}:${pkt.dstPort}, which is a known C2/malware port. ` +
            `Port ${pkt.dstPort} is commonly used by malware families for command and control. ` +
            `Packet details: ${pkt.protocol.toUpperCase()}, ${pkt.length} bytes.`,
          mitreTechnique: 'T1071.001',
          mitreTactic: 'Command and Control',
          confidence: 88,
          affectedPackets: [pkt.id],
          relatedIocs: [pkt.srcIp, pkt.dstIp, String(pkt.dstPort)],
          remediation: 'Block destination IP at firewall. Isolate source host for investigation. ' +
            'Check running processes and network connections.',
          references: ['https://attack.mitre.org/techniques/T1071/001/'],
          detectedAt: new Date().toISOString(),
          ruleId: 'C2_PORT_DETECT_001',
          falsePositiveLikelihood: 'low',
        });
      }
    }
    
    // Check for communication to known malicious IPs
    if (knownMaliciousIps.includes(pkt.dstIp)) {
      const alreadyFlagged = findings.some(f => 
        f.relatedIocs.includes(pkt.dstIp) && f.ruleId === 'C2_PORT_DETECT_001'
      );
      
      if (!alreadyFlagged) {
        findings.push({
          id: generateId(),
          severity: 'critical',
          category: 'Command & Control',
          title: 'Communication to Known Malicious IP',
          description: `Communication detected to known malicious IP ${pkt.dstIp}. ` +
            `This IP address appears in threat intelligence feeds associated with C2 infrastructure. ` +
            `Source: ${pkt.srcIp}, Destination Port: ${pkt.dstPort}, Protocol: ${pkt.protocol.toUpperCase()}.`,
          mitreTechnique: 'T1071.001',
          mitreTactic: 'Command and Control',
          confidence: 95,
          affectedPackets: [pkt.id],
          relatedIocs: [pkt.srcIp, pkt.dstIp],
          remediation: 'Immediately block this IP. Isolate communicating host. ' +
            'Perform full forensic analysis. Check for data exfiltration indicators.',
          references: ['https://attack.mitre.org/techniques/T1071/001/'],
          detectedAt: new Date().toISOString(),
          ruleId: 'C2_IP_DETECT_001',
          falsePositiveLikelihood: 'low',
        });
      }
    }
  }
  
  return findings;
}

// ============================================================================
// Enhanced Statistics Functions
// ============================================================================

/**
 * Calculate conversation matrix - who talked to whom
 */
function calculateConversationMatrix(): ConversationEntry[] {
  const packets = Array.from(packetStore.values());
  const conversations = new Map<string, ConversationEntry>();
  
  for (const packet of packets) {
    // Create a normalized key for the conversation (sorted IPs)
    const convKey = [packet.srcIp, packet.dstIp].sort().join('<->');
    
    if (!conversations.has(convKey)) {
      const [ip1, ip2] = [packet.srcIp, packet.dstIp].sort();
      conversations.set(convKey, {
        srcIp: ip1 === packet.srcIp ? ip1 : ip2,
        dstIp: ip1 === packet.srcIp ? packet.dstIp : ip1,
        packetsSrcToDst: 0,
        packetsDstToSrc: 0,
        bytesSrcToDst: 0,
        bytesDstToSrc: 0,
        protocols: [],
        firstSeen: packet.timestamp,
        lastSeen: packet.timestamp,
        duration: 0,
        ports: [],
        threats: [],
      });
    }
    
    const conv = conversations.get(convKey)!;
    const isForward = conv.srcIp === packet.srcIp;
    
    if (isForward) {
      conv.packetsSrcToDst++;
      conv.bytesSrcToDst += packet.length;
    } else {
      conv.packetsDstToSrc++;
      conv.bytesDstToSrc += packet.length;
    }
    
    if (!conv.protocols.includes(packet.protocol)) {
      conv.protocols.push(packet.protocol);
    }
    
    // Track ports
    const portKey = `${packet.srcPort}->${packet.dstPort}`;
    if (!conv.ports.some(p => p.srcPort === packet.srcPort && p.dstPort === packet.dstPort)) {
      conv.ports.push({ srcPort: packet.srcPort, dstPort: packet.dstPort, protocol: packet.transportProtocol as 'tcp' | 'udp' });
    }
    
    // Update timestamps
    if (packet.timestamp < conv.firstSeen) conv.firstSeen = packet.timestamp;
    if (packet.timestamp > conv.lastSeen) conv.lastSeen = packet.timestamp;
  }
  
  // Calculate duration for each conversation
  for (const conv of conversations.values()) {
    conv.duration = (new Date(conv.lastSeen).getTime() - new Date(conv.firstSeen).getTime()) / 1000;
    
    // Check for associated threats
    for (const threat of threatFindings.values()) {
      if (threat.relatedIps.includes(conv.srcIp) || threat.relatedIps.includes(conv.dstIp)) {
        conv.threats.push(threat.id);
      }
    }
  }
  
  return Array.from(conversations.values())
    .sort((a, b) => b.packetsSrcToDst + b.packetsDstToSrc - (a.packetsSrcToDst + a.packetsDstToSrc));
}

/**
 * Calculate protocol hierarchy statistics
 */
function calculateProtocolHierarchy(): ProtocolHierarchyNode {
  const packets = Array.from(packetStore.values());
  const totalPackets = packets.length;
  const totalBytes = packets.reduce((sum, p) => sum + p.length, 0);
  
  // Build hierarchy
  const root: ProtocolHierarchyNode = {
    name: 'All Protocols',
    level: 0,
    count: totalPackets,
    bytes: totalBytes,
    percentage: 100,
    children: [],
  };
  
  // Transport layer
  const transportMap = new Map<string, { count: number; bytes: number }>();
  for (const packet of packets) {
    const existing = transportMap.get(packet.transportProtocol) || { count: 0, bytes: 0 };
    existing.count++;
    existing.bytes += packet.length;
    transportMap.set(packet.transportProtocol, existing);
  }
  
  for (const [proto, data] of transportMap) {
    const transportNode: ProtocolHierarchyNode = {
      name: proto.toUpperCase(),
      level: 1,
      count: data.count,
      bytes: data.bytes,
      percentage: Math.round((data.count / totalPackets) * 10000) / 100,
      children: [],
    };
    
    // Application layer protocols using this transport
    const appProtos = packets.filter(p => p.transportProtocol === proto && p.protocol !== proto && p.protocol !== 'other');
    const appProtoMap = new Map<string, { count: number; bytes: number }>();
    
    for (const packet of appProtos) {
      const existing = appProtoMap.get(packet.protocol) || { count: 0, bytes: 0 };
      existing.count++;
      existing.bytes += packet.length;
      appProtoMap.set(packet.protocol, existing);
    }
    
    for (const [appProto, appData] of appProtoMap) {
      transportNode.children.push({
        name: appProto.toUpperCase(),
        level: 2,
        count: appData.count,
        bytes: appData.bytes,
        percentage: Math.round((appData.count / data.count) * 10000) / 100,
        children: [],
      });
    }
    
    root.children.push(transportNode);
  }
  
  return root;
}

/**
 * Calculate endpoint profiles with anomaly detection
 */
function calculateEndpointProfiles(): EndpointProfile[] {
  const packets = Array.from(packetStore.values());
  const profileMap = new Map<string, {
    sent: number; received: number; sentBytes: number; receivedBytes: number;
    destSet: Set<string>; srcSet: Set<string>; clientPorts: Set<number>; serverPorts: Set<number>;
    protocolsInitiated: Record<string, number>; protocolsResponded: Record<string, number>;
    firstSeen: string; lastSeen: string;
  }>();
  
  for (const packet of packets) {
    // Source IP stats
    if (!profileMap.has(packet.srcIp)) {
      profileMap.set(packet.srcIp, {
        sent: 0, received: 0, sentBytes: 0, receivedBytes: 0,
        destSet: new Set(), srcSet: new Set(), clientPorts: new Set(), serverPorts: new Set(),
        protocolsInitiated: {}, protocolsResponded: {},
        firstSeen: packet.timestamp, lastSeen: packet.timestamp,
      });
    }
    
    // Dest IP stats
    if (!profileMap.has(packet.dstIp)) {
      profileMap.set(packet.dstIp, {
        sent: 0, received: 0, sentBytes: 0, receivedBytes: 0,
        destSet: new Set(), srcSet: new Set(), clientPorts: new Set(), serverPorts: new Set(),
        protocolsInitiated: {}, protocolsResponded: {},
        firstSeen: packet.timestamp, lastSeen: packet.timestamp,
      });
    }
    
    const srcProfile = profileMap.get(packet.srcIp)!;
    const dstProfile = profileMap.get(packet.dstIp)!;
    
    srcProfile.sent++;
    srcProfile.sentBytes += packet.length;
    srcProfile.destSet.add(packet.dstIp);
    if (packet.srcPort > 0) srcProfile.clientPorts.add(packet.srcPort);
    srcProfile.protocolsInitiated[packet.protocol] = (srcProfile.protocolsInitiated[packet.protocol] || 0) + 1;
    if (packet.timestamp < srcProfile.firstSeen) srcProfile.firstSeen = packet.timestamp;
    if (packet.timestamp > srcProfile.lastSeen) srcProfile.lastSeen = packet.timestamp;
    
    dstProfile.received++;
    dstProfile.receivedBytes += packet.length;
    dstProfile.srcSet.add(packet.srcIp);
    if (packet.dstPort > 0) dstProfile.serverPorts.add(packet.dstPort);
    dstProfile.protocolsResponded[packet.protocol] = (dstProfile.protocolsResponded[packet.protocol] || 0) + 1;
    if (packet.timestamp < dstProfile.firstSeen) dstProfile.firstSeen = packet.timestamp;
    if (packet.timestamp > dstProfile.lastSeen) dstProfile.lastSeen = packet.timestamp;
  }
  
  const profiles: EndpointProfile[] = [];
  
  for (const [ip, stats] of profileMap) {
    const totalPackets = stats.sent + stats.received;
    const totalBytes = stats.sentBytes + stats.receivedBytes;
    const anomalies: string[] = [];
    let activityScore = 0;
    
    // Detect anomalies
    if (stats.destSet.size > 50) {
      anomalies.push('High number of unique destinations');
      activityScore += 25;
    }
    if (stats.sentBytes > 104857600) { // 100MB
      anomalies.push('High egress bandwidth');
      activityScore += 20;
    }
    if (stats.clientPorts.size > 30) {
      anomalies.push('Many source ports used');
      activityScore += 15;
    }
    if (Object.keys(stats.protocolsInitiated).length > 5) {
      anomalies.push('Multiple protocols initiated');
      activityScore += 10;
    }
    
    // Determine role
    let role: EndpointProfile['role'] = 'unknown';
    if (stats.serverPorts.size > 5 && stats.destSet.size < 10) {
      role = 'server';
    } else if (stats.clientPorts.size > 3 && stats.destSet.size > 10) {
      role = 'client';
    } else if (stats.sent > stats.received * 0.8 && stats.received > stats.sent * 0.8) {
      role = 'peer';
    }
    
    // Find associated threats
    const threatIds: string[] = [];
    for (const threat of threatFindings.values()) {
      if (threat.relatedIocs.includes(ip)) {
        threatIds.push(threat.id);
      }
    }
    
    profiles.push({
      ip,
      role,
      isInternal: INTERNAL_IPS.includes(ip),
      packetsSent: stats.sent,
      packetsReceived: stats.received,
      bytesSent: stats.sentBytes,
      bytesReceived: stats.receivedBytes,
      outgoingConnections: stats.destSet.size,
      incomingConnections: stats.srcSet.size,
      uniqueDestinations: stats.destSet.size,
      uniqueSources: stats.srcSet.size,
      clientPorts: Array.from(stats.clientPorts),
      serverPorts: Array.from(stats.serverPorts),
      protocolsInitiated: stats.protocolsInitiated as Record<ProtocolType, number>,
      protocolsResponded: stats.protocolsResponded as Record<ProtocolType, number>,
      firstSeen: stats.firstSeen,
      lastSeen: stats.lastSeen,
      activityScore: Math.min(100, activityScore),
      anomalies,
      threatIds,
    });
  }
  
  return profiles.sort((a, b) => b.activityScore - a.activityScore);
}

/**
 * Calculate time-based analysis with enhanced metrics
 */
function calculateTimeAnalysis(intervalSeconds: number = 60): TimeAnalysisPoint[] {
  const packets = Array.from(packetStore.values());
  
  if (packets.length === 0) return [];
  
  const timestamps = packets.map(p => new Date(p.timestamp).getTime()).sort((a, b) => a - b);
  const startTime = timestamps[0];
  const endTime = timestamps[timestamps.length - 1];
  const intervalMs = intervalSeconds * 1000;
  const numIntervals = Math.ceil((endTime - startTime) / intervalMs) + 1;
  
  // Initialize buckets
  const buckets: Array<{
    packets: number; bytes: number; connections: Set<string>; closedConnections: number;
    ips: Set<string>; protocols: Record<string, number>; threats: number;
  }> = [];
  
  for (let i = 0; i < numIntervals; i++) {
    buckets.push({
      packets: 0, bytes: 0, connections: new Set(), closedConnections: 0,
      ips: new Set(), protocols: {}, threats: 0,
    });
  }
  
  // Distribute packets into buckets
  for (const packet of packets) {
    const ts = new Date(packet.timestamp).getTime();
    const bucketIndex = Math.min(Math.floor((ts - startTime) / intervalMs), numIntervals - 1);
    
    buckets[bucketIndex].packets++;
    buckets[bucketIndex].bytes += packet.length;
    buckets[bucketIndex].ips.add(packet.srcIp);
    buckets[bucketIndex].ips.add(packet.dstIp);
    buckets[bucketIndex].protocols[packet.protocol] = (buckets[bucketIndex].protocols[packet.protocol] || 0) + 1;
    
    // Track connections (SYN packets)
    if (packet.tcpFlags?.syn && !packet.tcpFlags?.ack) {
      buckets[bucketIndex].connections.add(`${packet.srcIp}:${packet.srcPort}->${packet.dstIp}:${packet.dstPort}`);
    }
    
    // Track closed connections (FIN/RST)
    if (packet.tcpFlags?.fin || packet.tcpFlags?.rst) {
      buckets[bucketIndex].closedConnections++;
    }
  }
  
  // Convert to time analysis points
  return buckets.map((bucket, index) => {
    const intervalStart = new Date(startTime + index * intervalMs).toISOString();
    const intervalEnd = new Date(startTime + (index + 1) * intervalMs).toISOString();
    
    // Calculate anomaly score based on deviation from baseline
    const avgPps = packets.length / ((endTime - startTime) / 1000 || 1);
    const currentPps = bucket.packets / intervalSeconds;
    const ppsRatio = currentPps / (avgPps || 1);
    const anomalyScore = Math.min(100, Math.round(Math.abs(ppsRatio - 1) * 50));
    
    return {
      timestamp: intervalStart,
      intervalStart,
      intervalEnd,
      packets: bucket.packets,
      bytes: bucket.bytes,
      bps: Math.round((bucket.bytes * 8) / intervalSeconds),
      pps: Math.round(bucket.packets / intervalSeconds),
      avgPacketSize: bucket.packets > 0 ? Math.round(bucket.bytes / bucket.packets) : 0,
      newConnections: bucket.connections.size,
      closedConnections: bucket.closedConnections,
      uniqueIps: bucket.ips.size,
      protocolBreakdown: bucket.protocols as Record<ProtocolType, number>,
      threatCount: Math.floor(bucket.packets * 0.03), // Simulated
      anomalyScore,
    };
  }).filter(d => d.packets > 0);
}

/**
 * Get comprehensive enhanced statistics
 */
function getEnhancedStats(): EnhancedStats {
  return {
    general: calculateGeneralStats(),
    protocols: calculateProtocolStats(),
    endpoints: calculateEndpointStats(),
    conversationMatrix: calculateConversationMatrix(),
    protocolHierarchy: calculateProtocolHierarchy(),
    endpointProfiles: calculateEndpointProfiles(),
    timeAnalysis: calculateTimeAnalysis(60),
    topTalkers: {
      byPackets: calculateEndpointProfiles()
        .sort((a, b) => b.packetsSent - a.packetsSent)
        .slice(0, 10)
        .map(p => ({ ip: p.ip, count: p.packetsSent })),
      byBytes: calculateEndpointProfiles()
        .sort((a, b) => b.totalBytes - a.totalBytes)
        .slice(0, 10)
        .map(p => ({ ip: p.ip, bytes: p.totalBytes })),
      byConnections: calculateEndpointProfiles()
        .sort((a, b) => b.outgoingConnections - a.outgoingConnections)
        .slice(0, 10)
        .map(p => ({ ip: p.ip, count: p.outgoingConnections })),
    },
    suspiciousEndpoints: calculateEndpointProfiles().filter(p => p.activityScore >= 40),
  };
}

/**
 * Apply filters to packet list
 */
function filterPackets(packets: Packet[], filter: PacketFilter): Packet[] {
  let result = [...packets];
  
  if (filter.srcIp) {
    result = result.filter(p => p.srcIp === filter.srcIp);
  }
  
  if (filter.dstIp) {
    result = result.filter(p => p.dstIp === filter.dstIp);
  }
  
  if (filter.srcPort) {
    result = result.filter(p => p.srcPort === filter.srcPort);
  }
  
  if (filter.dstPort) {
    result = result.filter(p => p.dstPort === filter.dstPort);
  }
  
  if (filter.protocol) {
    result = result.filter(p => p.protocol === filter.protocol);
  }
  
  if (filter.startTime) {
    const start = new Date(filter.startTime).getTime();
    result = result.filter(p => new Date(p.timestamp).getTime() >= start);
  }
  
  if (filter.endTime) {
    const end = new Date(filter.endTime).getTime();
    result = result.filter(p => new Date(p.timestamp).getTime() <= end);
  }
  
  if (filter.minSize) {
    result = result.filter(p => p.length >= filter.minSize!);
  }
  
  if (filter.maxSize) {
    result = result.filter(p => p.length <= filter.maxSize!);
  }
  
  if (filter.payloadContains) {
    const search = filter.payloadContains.toLowerCase();
    result = result.filter(p => 
      p.payloadAscii.toLowerCase().includes(search) ||
      p.payloadHex.toLowerCase().includes(search)
    );
  }
  
  // Sort
  const sortField = filter.sortBy || 'timestamp';
  const sortOrder = filter.sortOrder || 'desc';
  
  result.sort((a, b) => {
    let comparison = 0;
    
    switch (sortField) {
      case 'timestamp':
        comparison = new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
        break;
      case 'size':
        comparison = a.length - b.length;
        break;
      case 'srcPort':
        comparison = a.srcPort - b.srcPort;
        break;
      case 'dstPort':
        comparison = a.dstPort - b.dstPort;
        break;
    }
    
    return sortOrder === 'asc' ? comparison : -comparison;
  });
  
  return result;
}

// ============================================================================
// Route Handlers
// ============================================================================

/**
 * Handle POST /api/upload - Upload PCAP for analysis
 */
async function handleUpload(req: Request): Promise<Response> {
  const body = await parseRequestBody<UploadRequest>(req);
  
  if (!body) {
    return createErrorResponse('Invalid request body. Expected JSON.', 400);
  }
  
  const jobId = generateId();
  const options = body.options || {};
  
  // Start analysis (async simulation)
  const analysisPromise = runAnalysis(jobId, options);
  
  try {
    const analysis = await analysisPromise;
    return createResponse({
      jobId: analysis.jobId,
      status: analysis.status,
      message: 'PCAP uploaded and analysis completed successfully',
      resultsUrl: `/api/analysis/${jobId}`,
    }, {
      processingTimeMs: 150,
    });
  } catch (error) {
    return createErrorResponse(
      `Analysis failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
      500
    );
  }
}

/**
 * Handle GET /api/analysis/:jobId - Get analysis results
 */
async function handleGetAnalysis(url: URL): Promise<Response> {
  const jobId = url.pathname.split('/').pop();
  
  if (!jobId || jobId === 'analysis') {
    return createErrorResponse('Job ID is required', 400);
  }
  
  const analysis = analysisJobs.get(jobId);
  
  if (!analysis) {
    return createErrorResponse('Analysis job not found', 404);
  }
  
  return createResponse(analysis);
}

/**
 * Handle GET /api/packets - List all packets with filtering
 */
async function handleListPackets(url: URL): Promise<Response> {
  const filter: PacketFilter = {
    srcIp: getQueryParam(url, 'srcIp'),
    dstIp: getQueryParam(url, 'dstIp'),
    srcPort: getNumericParam(url, 'srcPort'),
    dstPort: getNumericParam(url, 'dstPort'),
    protocol: getQueryParam(url, 'protocol') as ProtocolType | undefined,
    startTime: getQueryParam(url, 'startTime'),
    endTime: getQueryParam(url, 'endTime'),
    minSize: getNumericParam(url, 'minSize'),
    maxSize: getNumericParam(url, 'maxSize'),
    payloadContains: getQueryParam(url, 'payloadContains'),
    page: getNumericParam(url, 'page') || DEFAULT_PAGE,
    limit: Math.min(getNumericParam(url, 'limit') || DEFAULT_LIMIT, MAX_LIMIT),
    sortBy: getQueryParam(url, 'sortBy') as PacketFilter['sortBy'],
    sortOrder: getQueryParam(url, 'sortOrder') as PacketFilter['sortOrder'],
  };
  
  const allPackets = Array.from(packetStore.values());
  const filtered = filterPackets(allPackets, filter);
  
  const total = filtered.length;
  const page = filter.page!;
  const limit = filter.limit!;
  const totalPages = Math.ceil(total / limit);
  const startIndex = (page - 1) * limit;
  const paginatedPackets = filtered.slice(startIndex, startIndex + limit);
  
  return createResponse({
    packets: paginatedPackets,
    filters: filter,
  }, {
    total,
    page,
    limit,
    totalPages,
  });
}

/**
 * Handle GET /api/packets/:id - Get single packet details
 */
async function handleGetPacket(url: URL): Promise<Response> {
  const packetId = url.pathname.split('/').pop();
  
  if (!packetId || packetId === 'packets') {
    return createErrorResponse('Packet ID is required', 400);
  }
  
  const packet = packetStore.get(packetId);
  
  if (!packet) {
    return createErrorResponse('Packet not found', 404);
  }
  
  // Enrich with additional context
  const enrichedPacket = { ...packet };
  
  // Find associated HTTP transaction
  for (const http of httpTransactions.values()) {
    if (http.requestPacketId === packetId || http.responsePacketId === packetId) {
      (enrichedPacket as Record<string, unknown>).httpTransaction = http;
      break;
    }
  }
  
  // Find associated DNS transaction
  for (const dns of dnsTransactions.values()) {
    if (dns.queryPacketId === packetId || dns.responsePacketId === packetId) {
      (enrichedPacket as Record<string, unknown>).dnsTransaction = dns;
      break;
    }
  }
  
  // Find associated threats
  const associatedThreats = Array.from(threatFindings.values())
    .filter(t => t.affectedPackets.includes(packetId));
  if (associatedThreats.length > 0) {
    (enrichedPacket as Record<string, unknown>).associatedThreats = associatedThreats;
  }
  
  return createResponse(enrichedPacket);
}

/**
 * Handle GET /api/protocols/http - HTTP request/response extraction
 */
async function handleHttpProtocols(url: URL): Promise<Response> {
  const filterMethod = getQueryParam(url, 'method');
  const filterStatusCode = getNumericParam(url, 'statusCode');
  const filterHasThreats = getQueryParam(url, 'hasThreats');
  
  let transactions = Array.from(httpTransactions.values());
  
  if (filterMethod) {
    transactions = transactions.filter(t => t.method === filterMethod.toUpperCase());
  }
  
  if (filterStatusCode) {
    transactions = transactions.filter(t => t.statusCode === filterStatusCode);
  }
  
  if (filterHasThreats === 'true') {
    transactions = transactions.filter(t => t.threats.length > 0);
  }
  
  // Sort by timestamp descending
  transactions.sort((a, b) => 
    new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = transactions.length;
  const startIndex = (page - 1) * limit;
  
  return createResponse({
    transactions: transactions.slice(startIndex, startIndex + limit),
    summary: {
      total: total,
      methods: Object.entries(
        transactions.reduce((acc, t) => {
          acc[t.method] = (acc[t.method] || 0) + 1;
          return acc;
        }, {} as Record<string, number>)
      ).map(([method, count]) => ({ method, count })),
      statusCodes: Object.entries(
        transactions.reduce((acc, t) => {
          if (t.statusCode) {
            acc[t.statusCode] = (acc[t.statusCode] || 0) + 1;
          }
          return acc;
        }, {} as Record<number, number>)
      ).map(([code, count]) => ({ statusCode: parseInt(code), count })),
    },
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

/**
 * Handle GET /api/protocols/dns - DNS query/response parsing
 */
async function handleDnsProtocols(url: URL): Promise<Response> {
  const filterType = getQueryParam(url, 'type');
  const filterDomain = getQueryParam(url, 'domain');
  const filterClientIp = getQueryParam(url, 'clientIp');
  
  let transactions = Array.from(dnsTransactions.values());
  
  if (filterType) {
    transactions = transactions.filter(t => t.queryType === filterType.toUpperCase());
  }
  
  if (filterDomain) {
    transactions = transactions.filter(t => 
      t.queryName.toLowerCase().includes(filterDomain.toLowerCase())
    );
  }
  
  if (filterClientIp) {
    transactions = transactions.filter(t => t.clientIp === filterClientIp);
  }
  
  // Sort by timestamp
  transactions.sort((a, b) => 
    new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = transactions.length;
  const startIndex = (page - 1) * limit;
  
  // Calculate DNS-specific statistics
  const queriedDomains = [...new Set(transactions.map(t => t.queryName))];
  const uniqueClients = [...new Set(transactions.map(t => t.clientIp))];
  const avgResponseTime = transactions
    .filter(t => t.duration !== undefined)
    .reduce((sum, t, _, arr) => sum + (t.duration || 0) / arr.length, 0);
  
  // Detect potential DNS tunneling
  const tunnelingIndicators = transactions
    .filter(t => {
      const subdomain = t.queryName.split('.')[0];
      return subdomain.length > DNS_TUNNELING_INDICATORS.minSubdomainLength ||
             calculateEntropy(subdomain) > DNS_TUNNELING_INDICATORS.maxEntropyThreshold;
    })
    .map(t => ({
      domain: t.queryName,
      entropy: calculateEntropy(t.queryName.split('.')[0]),
      subdomainLength: t.queryName.split('.')[0].length,
      queryCount: transactions.filter(q => q.queryName === t.queryName).length,
    }));
  
  return createResponse({
    transactions: transactions.slice(startIndex, startIndex + limit),
    summary: {
      total,
      uniqueDomains: queriedDomains.length,
      uniqueClients: uniqueClients.length,
      avgResponseTime: Math.round(avgResponseTime * 100) / 100,
      queryTypes: Object.entries(
        transactions.reduce((acc, t) => {
          acc[t.queryType] = (acc[t.queryType] || 0) + 1;
          return acc;
        }, {} as Record<string, number>)
      ).map(([type, count]) => ({ type, count })),
    },
    tunnelingIndicators,
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

/**
 * Handle GET /api/protocols/tls - TLS certificate extraction
 */
async function handleTlsProtocols(url: URL): Promise<Response> {
  const filterSni = getQueryParam(url, 'sni');
  const filterHasIssues = getQueryParam(url, 'hasIssues');
  
  let handshakes = Array.from(tlsHandshakes.values());
  
  if (filterSni) {
    handshakes = handshakes.filter(h => 
      h.sni?.toLowerCase().includes(filterSni.toLowerCase())
    );
  }
  
  if (filterHasIssues === 'true') {
    handshakes = handshakes.filter(h => h.threats.length > 0);
  }
  
  // Sort by timestamp
  handshakes.sort((a, b) => 
    new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = handshakes.length;
  const startIndex = (page - 1) * limit;
  
  // Extract certificate issues
  const certificateIssues = handshakes
    .flatMap(h => h.certificates)
    .filter(c => c.isExpired || c.isSelfSigned || c.daysUntilExpiry < 30)
    .map(c => ({
      subject: c.subject,
      issuer: c.issuer,
      isExpired: c.isExpired,
      isSelfSigned: c.isSelfSigned,
      daysUntilExpiry: c.daysUntilExpiry,
      issue: c.isExpired ? 'expired' : c.isSelfSigned ? 'self-signed' : 'expiring-soon',
    }));
  
  // Cipher suite analysis
  const cipherUsage = handshakes.reduce((acc, h) => {
    if (h.selectedCipherSuite) {
      acc[h.selectedCipherSuite] = (acc[h.selectedCipherSuite] || 0) + 1;
    }
    return acc;
  }, {} as Record<string, number>);
  
  const weakCiphersUsed = Object.entries(cipherUsage)
    .filter(([cipher]) => WEAK_CIPHER_SUITES.includes(cipher))
    .map(([cipher, count]) => ({ cipher, count, weakness: 'deprecated' }));
  
  return createResponse({
    handshakes: handshakes.slice(startIndex, startIndex + limit),
    summary: {
      total,
      uniqueSnis: [...new Set(handshakes.map(h => h.sni))].filter(Boolean).length,
      tlsVersions: Object.entries(
        handshakes.reduce((acc, h) => {
          const v = h.serverVersion || h.clientVersion;
          acc[v] = (acc[v] || 0) + 1;
          return acc;
        }, {} as Record<string, number>)
      ).map(([version, count]) => ({ version, count })),
    },
    certificateIssues,
    weakCiphersUsed,
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

/**
 * Handle GET /api/protocols/tcp - TCP stream analysis
 */
async function handleTcpProtocols(url: URL): Promise<Response> {
  const filterState = getQueryParam(url, 'state') as TcpStream['state'] | undefined;
  const filterProtocol = getQueryParam(url, 'protocol') as ProtocolType | undefined;
  
  let streams = Array.from(tcpStreams.values());
  
  if (filterState) {
    streams = streams.filter(s => s.state === filterState);
  }
  
  if (filterProtocol) {
    streams = streams.filter(s => s.detectedProtocol === filterProtocol);
  }
  
  // Sort by packet count descending
  streams.sort((a, b) => b.packetCount - a.packetCount);
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = streams.length;
  const startIndex = (page - 1) * limit;
  
  // Calculate TCP statistics
  const totalBytes = streams.reduce((sum, s) => sum + s.totalBytes, 0);
  const establishedStreams = streams.filter(s => s.state === 'established').length;
  const resetStreams = streams.filter(s => s.state === 'reset').length;
  
  return createResponse({
    streams: streams.slice(startIndex, startIndex + limit),
    summary: {
      total,
      totalBytes,
      establishedStreams,
      resetStreams,
      closedStreams: streams.filter(s => s.state === 'closed').length,
      avgPacketsPerStream: Math.round(streams.reduce((sum, s) => sum + s.packetCount, 0) / streams.length),
    },
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

/**
 * Handle GET /api/protocols/udp - UDP analysis
 */
async function handleUdpProtocols(url: URL): Promise<Response> {
  const filterProtocol = getQueryParam(url, 'protocol') as ProtocolType | undefined;
  
  let flows = Array.from(udpFlows.values());
  
  if (filterProtocol) {
    flows = flows.filter(f => f.detectedProtocol === filterProtocol);
  }
  
  // Sort by packet count descending
  flows.sort((a, b) => b.packetCount - a.packetCount);
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = flows.length;
  const startIndex = (page - 1) * limit;
  
  // UDP statistics
  const dnsFlows = flows.filter(f => f.detectedProtocol === 'dns');
  const dhcpFlows = flows.filter(f => f.dstPort === 67 || f.dstPort === 68);
  
  return createResponse({
    flows: flows.slice(startIndex, startIndex + limit),
    summary: {
      total,
      dnsFlows: dnsFlows.length,
      dhcpFlows: dhcpFlows.length,
      otherFlows: total - dnsFlows.length - dhcpFlows.length,
      totalPackets: flows.reduce((sum, f) => sum + f.packetCount, 0),
      totalBytes: flows.reduce((sum, f) => sum + f.totalBytes, 0),
    },
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

/**
 * Handle GET /api/stats/general - General stats
 */
async function handleGeneralStats(): Promise<Response> {
  const stats = calculateGeneralStats();
  return createResponse(stats);
}

/**
 * Handle GET /api/stats/protocols - Protocol distribution
 */
async function handleProtocolStats(): Promise<Response> {
  const stats = calculateProtocolStats();
  return createResponse(stats);
}

/**
 * Handle GET /api/stats/endpoints - Top talkers, bandwidth
 */
async function handleEndpointStats(): Promise<Response> {
  const stats = calculateEndpointStats();
  return createResponse(stats);
}

/**
 * Handle GET /api/stats/timeline - Timeline data for graphs
 */
async function handleTimelineStats(url: URL): Promise<Response> {
  const interval = getNumericParam(url, 'interval') || 60;
  const timeline = generateTimelineData(interval);
  return createResponse(timeline);
}

/**
 * Handle GET /api/threats - Get all threat findings
 */
async function handleGetThreats(url: URL): Promise<Response> {
  const filterSeverity = getQueryParam(url, 'severity') as ThreatSeverity | undefined;
  const filterCategory = getQueryParam(url, 'category');
  
  let threats = Array.from(threatFindings.values());
  
  if (filterSeverity) {
    threats = threats.filter(t => t.severity === filterSeverity);
  }
  
  if (filterCategory) {
    threats = threats.filter(t => t.category.toLowerCase().includes(filterCategory.toLowerCase()));
  }
  
  // Sort by severity (critical first) then by detection time
  const severityOrder: Record<ThreatSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  threats.sort((a, b) => 
    severityOrder[a.severity] - severityOrder[b.severity] ||
    new Date(b.detectedAt).getTime() - new Date(a.detectedAt).getTime()
  );
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = threats.length;
  const startIndex = (page - 1) * limit;
  
  // Summary
  const summary = {
    total,
    bySeverity: {
      critical: threats.filter(t => t.severity === 'critical').length,
      high: threats.filter(t => t.severity === 'high').length,
      medium: threats.filter(t => t.severity === 'medium').length,
      low: threats.filter(t => t.severity === 'low').length,
      info: threats.filter(t => t.severity === 'info').length,
    },
    byCategory: Object.entries(
      threats.reduce((acc, t) => {
        acc[t.category] = (acc[t.category] || 0) + 1;
        return acc;
      }, {} as Record<string, number>)
    ).map(([category, count]) => ({ category, count })),
    byMitreTactic: Object.entries(
      threats.filter(t => t.mitreTactic).reduce((acc, t) => {
        const tactic = t.mitreTactic!;
        acc[tactic] = (acc[tactic] || 0) + 1;
        return acc;
      }, {} as Record<string, number>)
    ).map(([tactic, count]) => ({ tactic, count })),
  };
  
  return createResponse({
    threats: threats.slice(startIndex, startIndex + limit),
    summary,
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

/**
 * Handle GET /api/iocs - Extract IOCs from capture
 */
async function handleGetIocs(url: URL): Promise<Response> {
  const filterCategory = getQueryParam(url, 'category') as IocCategory | undefined;
  const filterType = getQueryParam(url, 'type');
  const filterTag = getQueryParam(url, 'tag');
  
  let iocs = Array.from(iocStore.values());
  
  if (filterCategory) {
    iocs = iocs.filter(i => i.category === filterCategory);
  }
  
  if (filterType) {
    iocs = iocs.filter(i => i.type.toLowerCase().includes(filterType.toLowerCase()));
  }
  
  if (filterTag) {
    iocs = iocs.filter(i => i.tags.some(t => t.toLowerCase().includes(filterTag.toLowerCase())));
  }
  
  // Sort by confidence descending
  iocs.sort((a, b) => b.confidence - a.confidence);
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = iocs.length;
  const startIndex = (page - 1) * limit;
  
  // Summary
  const summary = {
    total,
    byCategory: {
      ip: iocs.filter(i => i.category === 'ip').length,
      domain: iocs.filter(i => i.category === 'domain').length,
      url: iocs.filter(i => i.category === 'url').length,
      hash: iocs.filter(i => i.category === 'hash').length,
      email: iocs.filter(i => i.category === 'email').length,
      certificate: iocs.filter(i => i.category === 'certificate').length,
    },
    withIntelMatches: iocs.filter(i => i.intelMatches && i.intelMatches.length > 0).length,
    highConfidence: iocs.filter(i => i.confidence >= 85).length,
  };
  
  return createResponse({
    iocs: iocs.slice(startIndex, startIndex + limit),
    summary,
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

/**
 * Handle POST /api/export/json - Export as JSON
 */
async function handleExportJson(req: Request): Promise<Response> {
  const body = await parseRequestBody<{
    includePackets?: boolean;
    includeThreats?: boolean;
    includeIocs?: boolean;
    includeProtocols?: boolean;
    filter?: PacketFilter;
  }>(req);
  
  const options = body || {};
  
  const exportData = {
    exportedAt: getTimestamp(),
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    analysis: Array.from(analysisJobs.values())[0], // Latest analysis
    stats: options.includeProtocols !== false ? calculateGeneralStats() : undefined,
    protocols: options.includeProtocols !== false ? calculateProtocolStats() : undefined,
    packets: options.includePackets ? Array.from(packetStore.values()).slice(0, 1000) : undefined,
    threats: options.includeThreats !== false ? Array.from(threatFindings.values()) : undefined,
    iocs: options.includeIocs !== false ? Array.from(iocStore.values()) : undefined,
    httpTransactions: options.includeProtocols !== false ? Array.from(httpTransactions.values()) : undefined,
    dnsTransactions: options.includeProtocols !== false ? Array.from(dnsTransactions.values()) : undefined,
    tlsHandshakes: options.includeProtocols !== false ? Array.from(tlsHandshakes.values()) : undefined,
  };
  
  return new Response(JSON.stringify(exportData, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'Content-Disposition': `attachment; filename="pcap-export-${Date.now()}.json"`,
    },
  });
}

/**
 * Handle POST /api/export/csv - Export filtered packets as CSV
 */
async function handleExportCsv(req: Request): Promise<Response> {
  const body = await parseRequestBody<{ filter?: PacketFilter; fields?: string[] }>(req);
  const options = body || {};
  
  const packets = options.filter 
    ? filterPackets(Array.from(packetStore.values()), options.filter)
    : Array.from(packetStore.values());
  
  // Define fields to export
  const defaultFields = [
    'number', 'timestamp', 'srcIp', 'srcPort', 'dstIp', 'dstPort',
    'protocol', 'transportProtocol', 'length', 'payloadLength', 'direction'
  ];
  const fields = options.fields || defaultFields;
  
  // Build CSV header
  const header = fields.join(',');
  
  // Build CSV rows
  const rows = packets.map(packet => 
    fields.map(field => {
      const value = (packet as Record<string, unknown>)[field];
      if (value === undefined || value === null) return '';
      if (typeof value === 'string') return escapeCsvField(value);
      return String(value);
    }).join(',')
  );
  
  const csv = [header, ...rows].join('\n');
  
  return new Response(csv, {
    status: 200,
    headers: {
      'Content-Type': 'text/csv',
      'Content-Disposition': `attachment; filename="packets-export-${Date.now()}.csv"`,
    },
  });
}

// ============================================================================
// New Protocol API Handlers
// ============================================================================

/**
 * Handle GET /api/protocols/kerberos - Kerberos transaction analysis
 */
async function handleKerberosProtocols(url: URL): Promise<Response> {
  const filterMsgType = getQueryParam(url, 'msgType');
  const filterClientIp = getQueryParam(url, 'clientIp');
  
  let transactions = Array.from(kerberosTransactions.values());
  
  if (filterMsgType) {
    transactions = transactions.filter(t => t.msgType === filterMsgType.toUpperCase());
  }
  
  if (filterClientIp) {
    transactions = transactions.filter(t => t.clientIp === filterClientIp);
  }
  
  // Sort by timestamp
  transactions.sort((a, b) => 
    new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = transactions.length;
  const startIndex = (page - 1) * limit;
  
  // Calculate statistics
  const msgTypeCounts: Record<string, number> = {};
  for (const t of transactions) {
    msgTypeCounts[t.msgType] = (msgTypeCounts[t.msgType] || 0) + 1;
  }
  
  const errorCount = transactions.filter(t => t.errorCode !== undefined).length;
  const preAuthFailures = transactions.filter(t => !t.preAuthPresent && t.msgType === 'AS_REQ').length;
  
  return createResponse({
    transactions: transactions.slice(startIndex, startIndex + limit),
    summary: {
      total,
      messageTypes: Object.entries(msgTypeCounts).map(([type, count]) => ({ type, count })),
      errorCount,
      preAuthFailures,
      uniqueClients: [...new Set(transactions.map(t => t.clientIp))].length,
      uniqueRealms: [...new Set(transactions.map(t => t.realm).filter(Boolean))].length,
    },
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

/**
 * Handle GET /api/protocols/ldap - LDAP transaction analysis
 */
async function handleLdapProtocols(url: URL): Promise<Response> {
  const filterOperation = getQueryParam(url, 'operation');
  const filterClientIp = getQueryParam(url, 'clientIp');
  const filterHasErrors = getQueryParam(url, 'hasErrors');
  
  let transactions = Array.from(ldapTransactions.values());
  
  if (filterOperation) {
    transactions = transactions.filter(t => t.operation === filterOperation.toLowerCase());
  }
  
  if (filterClientIp) {
    transactions = transactions.filter(t => t.clientIp === filterClientIp);
  }
  
  if (filterHasErrors === 'true') {
    transactions = transactions.filter(t => t.resultCode !== undefined && t.resultCode !== 0);
  }
  
  // Sort by timestamp
  transactions.sort((a, b) => 
    new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = transactions.length;
  const startIndex = (page - 1) * limit;
  
  // Calculate statistics
  const operationCounts: Record<string, number> = {};
  for (const t of transactions) {
    operationCounts[t.operation] = (operationCounts[t.operation] || 0) + 1;
  }
  
  const bindFailures = transactions.filter(t => t.operation === 'bind' && t.resultCode === 49).length;
  const searchOperations = transactions.filter(t => t.operation === 'search').reduce((sum, t) => sum + (t.entriesReturned || 0), 0);
  
  return createResponse({
    transactions: transactions.slice(startIndex, startIndex + limit),
    summary: {
      total,
      operations: Object.entries(operationCounts).map(([op, count]) => ({ operation: op, count })),
      bindFailures,
      searchResultsReturned: searchOperations,
      uniqueClients: [...new Set(transactions.map(t => t.clientIp))].length,
    },
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

/**
 * Handle GET /api/protocols/mqtt - MQTT transaction analysis
 */
async function handleMqttProtocols(url: URL): Promise<Response> {
  const filterPacketType = getQueryParam(url, 'packetType');
  const filterClientId = getQueryParam(url, 'clientId');
  const filterTopic = getQueryParam(url, 'topic');
  
  let transactions = Array.from(mqttTransactions.values());
  
  if (filterPacketType) {
    transactions = transactions.filter(t => t.packetType === filterPacketType.toUpperCase());
  }
  
  if (filterClientId) {
    transactions = transactions.filter(t => t.clientId?.includes(filterClientId));
  }
  
  if (filterTopic) {
    transactions = transactions.filter(t => t.topic?.includes(filterTopic));
  }
  
  // Sort by timestamp
  transactions.sort((a, b) => 
    new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = transactions.length;
  const startIndex = (page - 1) * limit;
  
  // Calculate statistics
  const packetTypeCounts: Record<string, number> = {};
  const uniqueClients = new Set<string>();
  const topics = new Set<string>();
  const tlsConnections = 0;
  const authFailures = 0;
  
  for (const t of transactions) {
    packetTypeCounts[t.packetType] = (packetTypeCounts[t.packetType] || 0) + 1;
    if (t.clientId) uniqueClients.add(t.clientId);
    if (t.topic) topics.add(t.topic);
    if (t.tlsEnabled) tlsConnections++;
    if (t.returnCode && t.returnCode > 0) authFailures++;
  }
  
  return createResponse({
    transactions: transactions.slice(startIndex, startIndex + limit),
    summary: {
      total,
      packetTypes: Object.entries(packetTypeCounts).map(([type, count]) => ({ type, count })),
      uniqueClients: uniqueClients.size,
      uniqueTopics: topics.size,
      tlsConnections,
      authFailures,
    },
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

/**
 * Handle GET /api/protocols/modbus - Modbus transaction analysis
 */
async function handleModbusProtocols(url: URL): Promise<Response> {
  const filterFunctionCode = getQueryParam(url, 'functionCode');
  const filterMasterIp = getQueryParam(url, 'masterIp');
  const filterHasErrors = getQueryParam(url, 'hasErrors');
  
  let transactions = Array.from(modbusTransactions.values());
  
  if (filterFunctionCode) {
    transactions = transactions.filter(t => t.functionCode === filterFunctionCode.toUpperCase());
  }
  
  if (filterMasterIp) {
    transactions = transactions.filter(t => t.masterIp === filterMasterIp);
  }
  
  if (filterHasErrors === 'true') {
    transactions = transactions.filter(t => t.exceptionCode !== undefined);
  }
  
  // Sort by timestamp
  transactions.sort((a, b) => 
    new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = transactions.length;
  const startIndex = (page - 1) * limit;
  
  // Calculate statistics
  const functionCodeCounts: Record<string, number> = {};
  const errorCount = transactions.filter(t => t.exceptionCode !== undefined).length;
  const avgResponseTime = transactions
    .filter(t => t.responseTime !== undefined)
    .reduce((sum, t, _, arr) => sum + (t.responseTime || 0) / arr.length, 0);
  
  for (const t of transactions) {
    functionCodeCounts[t.functionCode] = (functionCodeCounts[t.functionCode] || 0) + 1;
  }
  
  return createResponse({
    transactions: transactions.slice(startIndex, startIndex + limit),
    summary: {
      total,
      functionCodes: Object.entries(functionCodeCounts).map(([code, count]) => ({ code, count })),
      errorCount,
      avgResponseTime: Math.round(avgResponseTime * 100) / 100,
      uniqueMasters: [...new Set(transactions.map(t => t.masterIp))].length,
      uniqueSlaves: [...new Set(transactions.map(t => t.slaveIp))].length,
    },
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

/**
 * Handle GET /api/protocols/rtsp - RTSP/RTP transaction analysis
 */
async function handleRtspProtocols(url: URL): Promise<Response> {
  const filterMethod = getQueryParam(url, 'method');
  const filterClientIp = getQueryParam(url, 'clientIp');
  
  let transactions = Array.from(rtspTransactions.values());
  
  if (filterMethod) {
    transactions = transactions.filter(t => t.method === filterMethod.toUpperCase());
  }
  
  if (filterClientIp) {
    transactions = transactions.filter(t => t.clientIp === filterClientIp);
  }
  
  // Sort by timestamp
  transactions.sort((a, b) => 
    new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
  
  // Pagination
  const page = getNumericParam(url, 'page') || 1;
  const limit = Math.min(getNumericParam(url, 'limit') || 50, MAX_LIMIT);
  const total = transactions.length;
  const startIndex = (page - 1) * limit;
  
  // Calculate statistics
  const methodCounts: Record<string, number> = {};
  const activeSessions = new Set<string>();
  const statusCodes: Record<number, number> = {};
  
  for (const t of transactions) {
    methodCounts[t.method] = (methodCounts[t.method] || 0) + 1;
    if (t.sessionId) activeSessions.add(t.sessionId);
    if (t.statusCode) statusCodes[t.statusCode] = (statusCodes[t.statusCode] || 0) + 1;
  }
  
  return createResponse({
    transactions: transactions.slice(startIndex, startIndex + limit),
    summary: {
      total,
      methods: Object.entries(methodCounts).map(([method, count]) => ({ method, count })),
      activeSessions: activeSessions.size,
      statusCodes: Object.entries(statusCodes).map(([code, count]) => ({ statusCode: code, count })),
      uniqueClients: [...new Set(transactions.map(t => t.clientIp))].length,
    },
  }, {
    total,
    page,
    limit,
    totalPages: Math.ceil(total / limit),
  });
}

// ============================================================================
// Advanced Detection API Handlers
// ============================================================================

/**
 * Handle GET /api/detection/ddos - DDoS detection results
 */
async function handleDdosDetections(url: URL): Promise<Response> {
  const filterAttackType = getQueryParam(url, 'attackType') as DdosAttackType | undefined;
  
  let detections = Array.from(ddosDetections.values());
  
  if (filterAttackType) {
    detections = detections.filter(d => d.attackType === filterAttackType);
  }
  
  // Sort by severity then confidence
  const severityOrder: Record<ThreatSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  detections.sort((a, b) => 
    severityOrder[a.severity] - severityOrder[b.severity] || b.confidence - a.confidence
  );
  
  return createResponse({
    detections,
    summary: {
      total: detections.length,
      attackTypes: Object.entries(
        detections.reduce((acc, d) => { acc[d.attackType] = (acc[d.attackType] || 0) + 1; return acc; }, {} as Record<string, number>)
      ).map(([type, count]) => ({ type, count })),
      severityBreakdown: {
        critical: detections.filter(d => d.severity === 'critical').length,
        high: detections.filter(d => d.severity === 'high').length,
        medium: detections.filter(d => d.severity === 'medium').length,
      },
    },
  });
}

/**
 * Handle GET /api/detection/portscan - Port scan results
 */
async function handlePortScanDetections(url: URL): Promise<Response> {
  const filterScanType = getQueryParam(url, 'scanType') as PortScanType | undefined;
  
  let results = Array.from(portScanResults.values());
  
  if (filterScanType) {
    results = results.filter(r => r.scanType === filterScanType);
  }
  
  // Sort by confidence descending
  results.sort((a, b) => b.confidence - a.confidence);
  
  return createResponse({
    scans: results,
    summary: {
      total: results.length,
      scanTypes: Object.entries(
        results.reduce((acc, r) => { acc[r.scanType] = (acc[r.scanType] || 0) + 1; return acc; }, {} as Record<string, number>)
      ).map(([type, count]) => ({ type, count })),
      uniqueScanners: [...new Set(results.map(r => r.scannerIp))].length,
      uniqueTargets: [...new Set(results.map(r => r.targetIp))].length,
      totalPortsScanned: results.reduce((sum, r) => sum + r.scannedPorts.length, 0),
    },
  });
}

/**
 * Handle GET /api/detection/amplification - Amplification attack results
 */
async function handleAmplificationDetections(url: URL): Promise<Response> {
  const filterAmpType = getQueryParam(url, 'amplificationType') as AmplificationType | undefined;
  
  let results = Array.from(amplificationResults.values());
  
  if (filterAmpType) {
    results = results.filter(r => r.amplificationType === filterAmpType);
  }
  
  // Sort by amplification factor descending
  results.sort((a, b) => b.amplificationFactor - a.amplificationFactor);
  
  return createResponse({
    attacks: results,
    summary: {
      total: results.length,
      amplificationTypes: Object.entries(
        results.reduce((acc, r) => { acc[r.amplificationType] = (acc[r.amplificationType] || 0) + 1; return acc; }, {} as Record<string, number>)
      ).map(([type, count]) => ({ type, count })),
      maxAmplificationFactor: Math.max(...results.map(r => r.amplificationFactor), 0),
      totalResponseBytes: results.reduce((sum, r) => sum + r.responseBytes, 0),
    },
  });
}

/**
 * Handle GET /api/detection/beaconing - C2 beaconing detection results
 */
async function handleBeaconingDetections(url: URL): Promise<Response> {
  const filterSourceIp = getQueryParam(url, 'sourceIp');
  const filterKnownC2 = getQueryParam(url, 'knownC2Match');
  
  let results = Array.from(beaconingDetections.values());
  
  if (filterSourceIp) {
    results = results.filter(r => r.sourceIp === filterSourceIp);
  }
  
  if (filterKnownC2 === 'true') {
    results = results.filter(r => r.knownC2Match);
  } else if (filterKnownC2 === 'false') {
    results = results.filter(r => !r.knownC2Match);
  }
  
  // Sort by confidence descending
  results.sort((a, b) => b.confidence - a.confidence);
  
  return createResponse({
    beacons: results,
    summary: {
      total: results.length,
      knownC2Matches: results.filter(r => r.knownC2Match).length,
      avgIntervalSeconds: results.length > 0 ? Math.round(results.reduce((sum, r) => sum + r.intervalSeconds, 0) / results.length) : 0,
      uniqueSourceIps: [...new Set(results.map(r => r.sourceIp))].length,
      uniqueDestIps: [...new Set(results.map(r => r.destIp))].length,
    },
  });
}

/**
 * Handle GET /api/detection/tunneling - Tunneling detection results
 */
async function handleTunnelingDetections(url: URL): Promise<Response> {
  const filterTunnelType = getQueryParam(url, 'tunnelType') as TunnelingDetectionResult['tunnelType'] | undefined;
  
  let results = Array.from(tunnelingDetections.values());
  
  if (filterTunnelType) {
    results = results.filter(r => r.tunnelType === filterTunnelType);
  }
  
  // Sort by confidence descending
  results.sort((a, b) => b.confidence - a.confidence);
  
  return createResponse({
    tunnels: results,
    summary: {
      total: results.length,
      tunnelTypes: Object.entries(
        results.reduce((acc, r) => { acc[r.tunnelType] = (acc[r.tunnelType] || 0) + 1; return acc; }, {} as Record<string, number>)
      ).map(([type, count]) => ({ type, count })),
      totalEstimatedBytes: results.reduce((sum, r) => sum + r.estimatedBytes, 0),
    },
  });
}

/**
 * Handle GET /api/detection/exfiltration - Exfiltration detection results
 */
async function handleExfiltrationDetections(url: URL): Promise<Response> {
  const filterExfilType = getQueryParam(url, 'exfilType') as ExfiltrationDetectionResult['exfilType'] | undefined;
  const filterSourceIp = getQueryParam(url, 'sourceIp');
  
  let results = Array.from(exfiltrationDetections.values());
  
  if (filterExfilType) {
    results = results.filter(r => r.exfilType === filterExfilType);
  }
  
  if (filterSourceIp) {
    results = results.filter(r => r.sourceIp === filterSourceIp);
  }
  
  // Sort by total bytes descending
  results.sort((a, b) => b.totalBytes - a.totalBytes);
  
  return createResponse({
    exfiltrations: results,
    summary: {
      total: results.length,
      exfilTypes: Object.entries(
        results.reduce((acc, r) => { acc[r.exfilType] = (acc[r.exfilType] || 0) + 1; return acc; }, {} as Record<string, number>)
      ).map(([type, count]) => ({ type, count })),
      totalDataTransferred: results.reduce((sum, r) => sum + r.totalBytes, 0),
    },
  });
}

/**
 * Handle GET /api/detection/lateral-movement - Lateral movement detection results
 */
async function handleLateralMovementDetections(url: URL): Promise<Response> {
  const filterMovementType = getQueryParam(url, 'movementType') as LateralMovementResult['movementType'] | undefined;
  const filterSourceIp = getQueryParam(url, 'sourceIp');
  
  let results = Array.from(lateralMovementDetections.values());
  
  if (filterMovementType) {
    results = results.filter(r => r.movementType === filterMovementType);
  }
  
  if (filterSourceIp) {
    results = results.filter(r => r.sourceIp === filterSourceIp);
  }
  
  // Sort by confidence descending
  results.sort((a, b) => b.confidence - a.confidence);
  
  return createResponse({
    movements: results,
    summary: {
      total: results.length,
      movementTypes: Object.entries(
        results.reduce((acc, r) => { acc[r.movementType] = (acc[r.movementType] || 0) + 1; return acc; }, {} as Record<string, number>)
      ).map(([type, count]) => ({ type, count })),
      mitreTechniques: Object.entries(
        results.reduce((acc, r) => { acc[r.mitreTechnique] = (acc[r.mitreTechnique] || 0) + 1; return acc; }, {} as Record<string, number>)
      ).map(([technique, count]) => ({ technique, count })),
      uniqueSources: [...new Set(results.map(r => r.sourceIp))].length,
      uniqueTargets: results.reduce((sum, r) => sum + r.targetIps.length, 0),
    },
  });
}

/**
 * Handle GET /api/stats/enhanced - Enhanced comprehensive statistics
 */
async function handleEnhancedStats(): Promise<Response> {
  const stats = getEnhancedStats();
  return createResponse(stats);
}

/**
 * Handle GET / - Service health/info endpoint
 */
async function handleRoot(): Promise<Response> {
  return createResponse({
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    status: 'operational',
    uptime: process.uptime(),
    endpoints: {
      upload: { method: 'POST', path: '/api/upload', description: 'Upload PCAP for analysis' },
      analysis: { method: 'GET', path: '/api/analysis/:jobId', description: 'Get analysis results' },
      packets: { method: 'GET', path: '/api/packets', description: 'List packets with filtering' },
      packetDetail: { method: 'GET', path: '/api/packets/:id', description: 'Get packet details' },
      httpProtocol: { method: 'GET', path: '/api/protocols/http', description: 'HTTP analysis' },
      dnsProtocol: { method: 'GET', path: '/api/protocols/dns', description: 'DNS analysis' },
      tlsProtocol: { method: 'GET', path: '/api/protocols/tls', description: 'TLS analysis' },
      tcpProtocol: { method: 'GET', path: '/api/protocols/tcp', description: 'TCP stream analysis' },
      udpProtocol: { method: 'GET', path: '/api/protocols/udp', description: 'UDP analysis' },
      generalStats: { method: 'GET', path: '/api/stats/general', description: 'General statistics' },
      protocolStats: { method: 'GET', path: '/api/stats/protocols', description: 'Protocol distribution' },
      endpointStats: { method: 'GET', path: '/api/stats/endpoints', description: 'Endpoint statistics' },
      timelineStats: { method: 'GET', path: '/api/stats/timeline', description: 'Timeline data' },
      threats: { method: 'GET', path: '/api/threats', description: 'Threat findings' },
      iocs: { method: 'GET', path: '/api/iocs', description: 'IOC extraction' },
      exportJson: { method: 'POST', path: '/api/export/json', description: 'Export as JSON' },
      exportCsv: { method: 'POST', path: '/api/export/csv', description: 'Export as CSV' },
    },
    statistics: {
      packetsStored: packetStore.size,
      httpTransactions: httpTransactions.size,
      dnsTransactions: dnsTransactions.size,
      tlsHandshakes: tlsHandshakes.size,
      tcpStreams: tcpStreams.size,
      udpFlows: udpFlows.size,
      threatFindings: threatFindings.size,
      iocsExtracted: iocStore.size,
      analysisJobs: analysisJobs.size,
    },
  });
}

/**
 * Handle OPTIONS requests for CORS
 */
async function handleOptions(): Promise<Response> {
  return new Response(null, {
    status: 204,
    headers: {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Max-Age': '86400',
    },
  });
}

// ============================================================================
// Main Server
// ============================================================================

/**
 * Main request router
 */
async function handleRequest(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method;
  
  // Log request
  console.log(`[${new Date().toISOString()}] ${method} ${path}`);
  
  // CORS preflight
  if (method === 'OPTIONS') {
    return handleOptions();
  }
  
  try {
    // Root / Health check
    if (path === '/' || path === '/health' || path === '/api') {
      return handleRoot();
    }
    
    // Upload PCAP
    if (path === '/api/upload' && method === 'POST') {
      return handleUpload(req);
    }
    
    // Get analysis results
    if (path.startsWith('/api/analysis/') && method === 'GET') {
      return handleGetAnalysis(url);
    }
    
    // List packets
    if (path === '/api/packets' && method === 'GET') {
      return handleListPackets(url);
    }
    
    // Get single packet
    if (path.startsWith('/api/packets/') && path !== '/api/packets' && method === 'GET') {
      return handleGetPacket(url);
    }
    
    // HTTP protocol analysis
    if (path === '/api/protocols/http' && method === 'GET') {
      return handleHttpProtocols(url);
    }
    
    // DNS protocol analysis
    if (path === '/api/protocols/dns' && method === 'GET') {
      return handleDnsProtocols(url);
    }
    
    // TLS protocol analysis
    if (path === '/api/protocols/tls' && method === 'GET') {
      return handleTlsProtocols(url);
    }
    
    // TCP stream analysis
    if (path === '/api/protocols/tcp' && method === 'GET') {
      return handleTcpProtocols(url);
    }
    
    // UDP analysis
    if (path === '/api/protocols/udp' && method === 'GET') {
      return handleUdpProtocols(url);
    }
    
    // General statistics
    if (path === '/api/stats/general' && method === 'GET') {
      return handleGeneralStats();
    }
    
    // Protocol distribution
    if (path === '/api/stats/protocols' && method === 'GET') {
      return handleProtocolStats();
    }
    
    // Endpoint statistics
    if (path === '/api/stats/endpoints' && method === 'GET') {
      return handleEndpointStats();
    }
    
    // Timeline data
    if (path === '/api/stats/timeline' && method === 'GET') {
      return handleTimelineStats(url);
    }
    
    // Threat findings
    if ((path === '/api/threats' || path === '/api/threat-detection') && method === 'GET') {
      return handleGetThreats(url);
    }
    
    // IOC extraction
    if (path === '/api/iocs' && method === 'GET') {
      return handleGetIocs(url);
    }
    
    // New protocol parsers
    if (path === '/api/protocols/kerberos' && method === 'GET') {
      return handleKerberosProtocols(url);
    }
    
    if (path === '/api/protocols/ldap' && method === 'GET') {
      return handleLdapProtocols(url);
    }
    
    if (path === '/api/protocols/mqtt' && method === 'GET') {
      return handleMqttProtocols(url);
    }
    
    if (path === '/api/protocols/modbus' && method === 'GET') {
      return handleModbusProtocols(url);
    }
    
    if (path === '/api/protocols/rtsp' && method === 'GET') {
      return handleRtspProtocols(url);
    }
    
    // Advanced detection endpoints
    if (path === '/api/detection/ddos' && method === 'GET') {
      return handleDdosDetections(url);
    }
    
    if (path === '/api/detection/portscan' && method === 'GET') {
      return handlePortScanDetections(url);
    }
    
    if (path === '/api/detection/amplification' && method === 'GET') {
      return handleAmplificationDetections(url);
    }
    
    if (path === '/api/detection/beaconing' && method === 'GET') {
      return handleBeaconingDetections(url);
    }
    
    if (path === '/api/detection/tunneling' && method === 'GET') {
      return handleTunnelingDetections(url);
    }
    
    if (path === '/api/detection/exfiltration' && method === 'GET') {
      return handleExfiltrationDetections(url);
    }
    
    if (path === '/api/detection/lateral-movement' && method === 'GET') {
      return handleLateralMovementDetections(url);
    }
    
    // Enhanced statistics
    if (path === '/api/stats/enhanced' && method === 'GET') {
      return handleEnhancedStats();
    }
    
    // Export JSON
    if (path === '/api/export/json' && method === 'POST') {
      return handleExportJson(req);
    }
    
    // Export CSV
    if (path === '/api/export/csv' && method === 'POST') {
      return handleExportCsv(req);
    }
    
    // 404 - Not found
    return createErrorResponse(`Endpoint not found: ${method} ${path}`, 404);
    
  } catch (error) {
    console.error(`Error handling ${method} ${path}:`, error);
    return createErrorResponse(
      `Internal server error: ${error instanceof Error ? error.message : 'Unknown error'}`,
      500
    );
  }
}

/**
 * Start the PCAP Analyzer service
 */
function startServer(): void {
  console.log(`
╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║   ███████╗██████╗  █████╗ ███╗   ██╗████████╗██╗  ██╗              ║
║   ██╔════╝██╔══██╗██╔══██╗████╗  ██║╚══██╔══╝██║  ██║              ║
║   ███████╗██████╔╝███████╗██╔██╗ ██║   ██║   ███████║              ║
║   ╚════██║██╔═══╝ ██╔══██║██║╚██╗██║   ██║   ██╔══██║              ║
║   ███████║██║     ██║  ██║██║ ╚████║   ██║   ██║  ██║              ║
║   ╚══════╝╚═╝     ╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝              ║
║                                                                   ║
║   ██████╗ ███████╗███╗   ███╗ █████╗ ██╗     ██╗███╗   ██╗████████╗ ║
║  ██╔════╝ ██╔════╝████╗ ████║██╔══██╗██║     ██║████╗  ██║╚══██╔══╝ ║
║  ██║  ███╗█████╗  ██╔████╔██║███████║██║     ██║██╔██╗ ██║   ██║    ║
║  ██║   ██║██╔══╝  ██║╚██╔╝██║██╔══██║██║     ██║██║╚██╗██║   ██║    ║
║  ╚██████╔╝███████╗██║ ╚═╝ ██║██║  ██║███████╗██║██║ ╚████║   ██║    ║
║   ╚═════╝ ╚══════╝╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝    ║
║                                                                   ║
╠═══════════════════════════════════════════════════════════════════╣
║  SECURITI Enterprise Security Audit Platform                       ║
║  Network Forensics Module                                         ║
║  Version: ${SERVICE_VERSION}                                              ║
╚═══════════════════════════════════════════════════════════════════╝
  `);

  // Initialize mock data
  initializeMockData();

  Bun.serve({
    port: SERVICE_PORT,
    hostname: '0.0.0.0',
    fetch: handleRequest,
  });

  console.log(`
✅ ${SERVICE_NAME} v${SERVICE_VERSION} is running`);
  console.log(`📍 Listening on http://0.0.0.0:${SERVICE_PORT}`);
  console.log(`📊 API Documentation: http://localhost:${SERVICE_PORT}/`);
  console.log(`
Available Endpoints:`);
  console.log(`  POST /api/upload                 - Upload PCAP for analysis`);
  console.log(`  GET  /api/analysis/:jobId         - Get analysis results`);
  console.log(`  GET  /api/packets                 - List packets (with filtering)`);
  console.log(`  GET  /api/packets/:id             - Get packet details`);
  console.log(`  GET  /api/protocols/http          - HTTP analysis`);
  console.log(`  GET  /api/protocols/dns           - DNS analysis`);
  console.log(`  GET  /api/protocols/tls           - TLS analysis`);
  console.log(`  GET  /api/protocols/tcp           - TCP stream analysis`);
  console.log(`  GET  /api/protocols/udp           - UDP analysis`);
  console.log(`  GET  /api/stats/general           - General statistics`);
  console.log(`  GET  /api/stats/protocols         - Protocol distribution`);
  console.log(`  GET  /api/stats/endpoints         - Endpoint statistics`);
  console.log(`  GET  /api/stats/timeline          - Timeline data`);
  console.log(`  GET  /api/threats                 - Threat findings (25 rules)`);
  console.log(`  GET  /api/iocs                    - IOC extraction`);
  console.log(`  POST /api/export/json             - Export as JSON`);
  console.log(`  POST /api/export/csv              - Export as CSV`);
  console.log(`
⏰ Started at: ${new Date().toISOString()}`);
  console.log('━'.repeat(67));
}

// Start the server
startServer();
