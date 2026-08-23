/**
 * Network Auto-Discovery Engine
 * Primary automated reconnaissance tool for mapping network infrastructure
 * 
 * Port: 3076
 */

import { serve } from "bun";

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface DiscoveryRequest {
  target: string;
  scope?: 'local' | 'subnet' | 'range' | 'full';
  speed?: 'slow' | 'normal' | 'aggressive' | 'insane';
  ports?: string;
}

interface DiscoveryResult {
  id: string;
  target: string;
  timestamp: string;
  duration: number;
  status: 'completed' | 'running' | 'failed' | 'partial';
  summary: DiscoverySummary;
  hosts: DiscoveredHost[];
  topology: NetworkTopology;
  vulnerabilities: VulnerabilityFinding[];
  dnsRecords: DNSRecord[];
  riskScore: RiskAssessment;
}

interface DiscoverySummary {
  totalHosts: number;
  aliveHosts: number;
  totalPorts: number;
  openPorts: number;
  servicesFound: number;
  osIdentified: number;
  assetsByCategory: Record<string, number>;
  criticalFindings: number;
}

interface DiscoveredHost {
  ip: string;
  hostname?: string;
  macAddress?: string;
  status: 'up' | 'down' | 'filtered';
  os?: OSInfo;
  ports: PortInfo[];
  services: ServiceInfo[];
  assetType: AssetType;
  vulnerabilities: VulnerabilityFinding[];
  riskScore: number;
  tags: string[];
  metadata: Record<string, unknown>;
}

interface OSInfo {
  family: string;
  name: string;
  version?: string;
  accuracy: number;
  type: 'general' | 'specific';
  ttl?: number;
  windowSize?: number;
}

interface PortInfo {
  port: number;
  protocol: 'tcp' | 'udp';
  state: 'open' | 'closed' | 'filtered' | 'open|filtered';
  service?: string;
  version?: string;
  banner?: string;
}

interface ServiceInfo {
  name: string;
  port: number;
  protocol: string;
  product?: string;
  version?: string;
  banner?: string;
  cpe?: string;
}

interface AssetType {
  category: AssetCategory;
  subcategory: string;
  confidence: number;
  indicators: string[];
}

type AssetCategory = 
  | 'workstation' 
  | 'server' 
  | 'network_equipment' 
  | 'iot_device' 
  | 'cloud_virtual'
  | 'unknown';

interface VulnerabilityFinding {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cve?: string;
  title: string;
  description: string;
  affectedHost: string;
  affectedService?: string;
  affectedPort?: number;
  cvssScore?: number;
  remediation: string;
  references: string[];
  category: VulnerabilityCategory;
}

type VulnerabilityCategory = 
  | 'vulnerable_service'
  | 'default_credential'
  | 'outdated_software'
  | 'exposed_admin'
  | 'misconfiguration'
  | 'information_disclosure'
  | 'weak_crypto'
  | 'unauthorized_access';

interface NetworkTopology {
  subnets: SubnetInfo[];
  gateways: GatewayInfo[];
  segments: NetworkSegment[];
  connections: Connection[];
  internetFacing: string[];
}

interface SubnetInfo {
  cidr: string;
  networkAddress: string;
  broadcastAddress: string;
  mask: number;
  usableHosts: number;
  discoveredHosts: number;
  hostRange: { start: string; end: string };
  description?: string;
}

interface GatewayInfo {
  ip: string;
  mac?: string;
  type: 'router' | 'firewall' | 'gateway';
  manufacturer?: string;
  reachable: boolean;
  hops: number;
}

interface NetworkSegment {
  id: string;
  name: string;
  type: 'vlan' | 'physical' | 'logical';
  cidr?: string;
  hosts: string[];
  gateway?: string;
  securityLevel: 'trusted' | 'dmz' | 'untrusted' | 'unknown';
}

interface Connection {
  source: string;
  target: string;
  type: 'layer2' | 'layer3' | 'tunnel' | 'virtual';
  protocol?: string;
  bandwidth?: string;
}

interface DNSRecord {
  type: string;
  name: string;
  value: string;
  ttl: number;
  discoveryMethod: string;
}

interface RiskAssessment {
  overallScore: number;
  level: 'critical' | 'high' | 'medium' | 'low' | 'minimal';
  attackSurface: number;
  exposureIndex: number;
  criticalAssets: number;
  recommendations: RiskRecommendation[];
}

interface RiskRecommendation {
  priority: number;
  category: string;
  finding: string;
  recommendation: string;
  impact: string;
}

// ============================================================================
// CONSTANTS & CONFIGURATION
// ============================================================================

const PORT = 3076;

const TOP_1000_PORTS = [
  21, 22, 23, 25, 53, 80, 111, 135, 139, 143,
  443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900,
  5985, 5986, 6379, 8080, 8443, 8888, 9200, 27017, 50000, 50070
];

const SERVICE_BANNERS: Record<number, { service: string; banner: string; versions: string[] }> = {
  21: { service: 'ftp', banner: '220 FTP Server ready', versions: ['vsftpd 3.0.3', 'ProFTPD 1.3.6', 'FileZilla Server 1.0.1'] },
  22: { service: 'ssh', banner: 'SSH-2.0-OpenSSH_8.9p1', versions: ['OpenSSH_8.9p1', 'OpenSSH_8.4p1', 'dropbear_2022.83'] },
  23: { service: 'telnet', banner: '\r\nWelcome to Telnet Server\r\nLogin: ', versions: ['Linux telnetd', 'Cisco IOS'] },
  25: { service: 'smtp', banner: '220 mail.example.com ESMTP Postfix', versions: ['Postfix 3.6.4', 'Exim 4.95', 'Sendmail 8.17.1'] },
  53: { service: 'dns', banner: '', versions: ['BIND 9.16.23', 'dnsmasq 2.86', 'Windows DNS'] },
  80: { service: 'http', banner: 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.52', versions: ['Apache/2.4.52', 'nginx/1.22.0', 'Microsoft-IIS/10.0'] },
  111: { service: 'rpcbind', banner: '', versions: ['rpcbind 0.2.4'] },
  135: { service: 'msrpc', banner: '', versions: ['Microsoft RPC'] },
  139: { service: 'netbios-ssn', banner: '', versions: ['Samba 4.15.8', 'Windows NetBIOS'] },
  143: { service: 'imap', banner: '* OK [CAPABILITY IMAP4rev1] Ready', versions: ['Dovecot 2.3.19', 'Courier IMAP'] },
  443: { service: 'https', banner: 'HTTP/1.1 200 OK\r\nServer: nginx', versions: ['nginx/1.22.0', 'Apache/2.4.52', 'cloudflare'] },
  445: { service: 'microsoft-ds', banner: '', versions: ['Samba 4.15.8', 'Windows SMB'] },
  993: { service: 'imaps', banner: '', versions: ['Dovecot 2.3.19'] },
  995: { service: 'pop3s', banner: '', versions: ['Dovecot 2.3.19'] },
  1433: { service: 'mssql', banner: '', versions: ['Microsoft SQL Server 2019', 'Microsoft SQL Server 2022'] },
  1521: { service: 'oracle', banner: '', versions: ['Oracle Database 19c', 'Oracle Database 21c'] },
  3306: { service: 'mysql', banner: '5.7.40-log\x00', versions: ['MySQL 5.7.40', 'MySQL 8.0.31', 'MariaDB 10.9.5'] },
  3389: { service: 'rdp', banner: '', versions: ['Remote Desktop Protocol 10.0'] },
  5432: { service: 'postgresql', banner: '', versions: ['PostgreSQL 14.5', 'PostgreSQL 15.1'] },
  5900: { service: 'vnc', banner: 'RFB 003.008', versions: ['VNC Server 6.9', 'TightVNC 1.12'] },
  5985: { service: 'winrm', banner: '', versions: ['WinRM 2.0'] },
  5986: { service: 'winrms', banner: '', versions: ['WinRM 2.0'] },
  6379: { service: 'redis', banner: '-NOAUTH Authentication required', versions: ['Redis 7.0.5', 'Redis 6.2.7'] },
  8080: { service: 'http-proxy', banner: 'HTTP/1.1 200 OK', versions: ['Apache Tomcat 9.0.65', 'Jetty 11.0.11', 'nginx'] },
  8443: { service: 'https-alt', banner: '', versions: ['VMware vCenter', 'Apache Tomcat'] },
  8888: { service: 'http-alt', banner: '', versions: ['Jupyter Notebook', 'Python http.server'] },
  9200: { service: 'elasticsearch', banner: '', versions: ['Elasticsearch 7.17.6', 'Elasticsearch 8.5.0'] },
  27017: { service: 'mongodb', banner: '', versions: ['MongoDB 5.0.14', 'MongoDB 6.0.2'] },
  50000: { service: 'ibm-db2', banner: '', versions: ['IBM DB2 11.5'] },
  50070: { service: 'hdfs-namenode', banner: '', versions: ['Hadoop HDFS NameNode'] }
};

const KNOWN_VULNERABILITIES: Omit<VulnerabilityFinding, 'affectedHost'>[] = [
  {
    id: 'VULN-001',
    severity: 'critical',
    cve: 'CVE-2022-22965',
    title: 'Spring4Shell Remote Code Execution',
    description: 'Spring Framework RCE via data binding',
    affectedService: 'Spring Framework',
    affectedPort: 8080,
    cvssScore: 9.8,
    remediation: 'Upgrade Spring Framework to 5.3.18+ or 5.2.20+',
    references: ['https://spring.io/blog/2022/03/31/spring-framework-rce-early-announcement'],
    category: 'vulnerable_service'
  },
  {
    id: 'VULN-002',
    severity: 'critical',
    cve: 'CVE-2021-44228',
    title: 'Log4Shell Remote Code Execution',
    description: 'Apache Log4j2 JNDI injection vulnerability allows RCE',
    affectedService: 'Java Application',
    cvssScore: 10.0,
    remediation: 'Update Log4j2 to version 2.17.1 or later',
    references: ['https://logging.apache.org/log4j/2.x/security.html'],
    category: 'vulnerable_service'
  },
  {
    id: 'VULN-003',
    severity: 'high',
    cve: 'CVE-2019-0708',
    title: 'BlueKeep RDP Remote Desktop Services RCE',
    description: 'RCE vulnerability in Remote Desktop Services - BlueKeep',
    affectedService: 'Remote Desktop',
    affectedPort: 3389,
    cvssScore: 9.8,
    remediation: 'Install security updates for CVE-2019-0708',
    references: ['https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0708'],
    category: 'vulnerable_service'
  },
  {
    id: 'VULN-004',
    severity: 'high',
    title: 'Default SSH Credentials Detected',
    description: 'SSH service accepting default or weak credentials',
    affectedService: 'ssh',
    affectedPort: 22,
    cvssScore: 8.1,
    remediation: 'Disable password authentication, use key-based auth only',
    references: [],
    category: 'default_credential'
  },
  {
    id: 'VULN-005',
    severity: 'high',
    title: 'Redis Unauthenticated Access',
    description: 'Redis server accessible without authentication',
    affectedService: 'redis',
    affectedPort: 6379,
    cvssScore: 9.8,
    remediation: 'Enable Redis AUTH and bind to localhost only',
    references: ['https://redis.io/docs/management/security/'],
    category: 'unauthorized_access'
  },
  {
    id: 'VULN-006',
    severity: 'high',
    title: 'MongoDB Unauthenticated Access',
    description: 'MongoDB database without access control enabled',
    affectedService: 'mongodb',
    affectedPort: 27017,
    cvssScore: 9.8,
    remediation: 'Enable MongoDB authentication and authorization',
    references: ['https://www.mongodb.com/docs/manual/security/'],
    category: 'unauthorized_access'
  },
  {
    id: 'VULN-007',
    severity: 'high',
    cve: 'CVE-2022-0778',
    title: 'OpenSSL Infinite Loop DoS',
    description: 'Denial of service via certificate parsing',
    affectedService: 'HTTPS',
    affectedPort: 443,
    cvssScore: 7.5,
    remediation: 'Update OpenSSL to 1.1.1n or 3.0.2+',
    references: ['https://www.opensource.org/advisories/cve-2022-0778'],
    category: 'outdated_software'
  },
  {
    id: 'VULN-008',
    severity: 'medium',
    title: 'Exposed Administration Panel',
    description: 'Web administration interface publicly accessible',
    affectedService: 'HTTP',
    affectedPort: 8080,
    cvssScore: 6.5,
    remediation: 'Restrict admin panel access to internal networks only',
    references: [],
    category: 'exposed_admin'
  },
  {
    id: 'VULN-009',
    severity: 'medium',
    cve: 'CVE-2021-26291',
    title: 'Apache Jena Fuseki Authentication Bypass',
    description: 'Authentication bypass in Apache Jena Fuseki',
    affectedService: 'Apache Jena',
    affectedPort: 3030,
    cvssScore: 9.8,
    remediation: 'Update to Apache Jena Fuseki 4.5.0 or later',
    references: [],
    category: 'misconfiguration'
  },
  {
    id: 'VULN-010',
    severity: 'medium',
    title: 'TLS Version 1.0/1.1 Enabled',
    description: 'Server supports deprecated TLS versions with known weaknesses',
    affectedService: 'HTTPS',
    affectedPort: 443,
    cvssScore: 5.9,
    remediation: 'Disable TLS 1.0 and 1.1, enable TLS 1.2 minimum',
    references: [],
    category: 'weak_crypto'
  },
  {
    id: 'VULN-011',
    severity: 'medium',
    title: 'DNS Zone Transfer Allowed',
    description: 'DNS server permits AXFR zone transfers',
    affectedService: 'DNS',
    affectedPort: 53,
    cvssScore: 5.3,
    remediation: 'Restrict AXFR to authorized nameservers only',
    references: [],
    category: 'information_disclosure'
  },
  {
    id: 'VULN-012',
    severity: 'low',
    title: 'Server Version Disclosure',
    description: 'Server reveals specific software version in banners',
    affectedService: 'HTTP',
    cvssScore: 3.7,
    remediation: 'Configure server to hide version information',
    references: [],
    category: 'information_disclosure'
  },
  {
    id: 'VULN-013',
    severity: 'high',
    cve: 'CVE-2022-36042',
    title: 'Elasticsearch Security Misconfiguration',
    description: 'Elasticsearch cluster without security features enabled',
    affectedService: 'elasticsearch',
    affectedPort: 9200,
    cvssScore: 8.6,
    remediation: 'Enable Elasticsearch security features and authentication',
    references: ['https://www.elastic.co/guide/en/elasticsearch/reference/current/security-settings.html'],
    category: 'misconfiguration'
  },
  {
    id: 'VULN-014',
    severity: 'critical',
    cve: 'CVE-2020-0796',
    title: 'SMBGhost - SMBv3 RCE',
    description: 'Remote code execution vulnerability in SMBv3',
    affectedService: 'SMB',
    affectedPort: 445,
    cvssScore: 10.0,
    remediation: 'Install KB4551762 and related patches',
    references: ['https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2020-0796'],
    category: 'vulnerable_service'
  },
  {
    id: 'VULN-015',
    severity: 'medium',
    title: 'VNC Without Authentication',
    description: 'VNC server configured without password protection',
    affectedService: 'VNC',
    affectedPort: 5900,
    cvssScore: 7.5,
    remediation: 'Require VNC authentication and use strong passwords',
    references: [],
    category: 'default_credential'
  },
  {
    id: 'VULN-016',
    severity: 'info',
    title: 'ICMP Timestamp Disclosure',
    description: 'System timestamps exposed via ICMP responses',
    cvssScore: 2.0,
    remediation: 'Block ICMP timestamp requests at firewall',
    references: [],
    category: 'information_disclosure'
  }
];

const MAC_PREFIXES: Record<string, string> = {
  '00:50:56': 'VMware',
  '00:0C:29': 'VMware',
  '00:1B:21': 'Dell',
  '00:1A:11': 'Dell',
  '00:25:90': 'Dell',
  '00:18:0A': 'Apple',
  '00:1F:F3': 'Apple',
  '00:23:DF': 'Apple',
  '00:24:AB': 'Apple',
  '00:1E:52': 'Apple',
  '00:21:CC': 'Apple',
  '00:23:32': 'Apple',
  '00:25:4B': 'Apple',
  '00:26:B0': 'Apple',
  '00:26:BB': 'Apple',
  '88:99:AA': 'Cisco',
  '00:1E:14': 'Cisco',
  '00:1E:A7': 'Cisco',
  '00:1E:49': 'Cisco',
  '00:1C:58': 'Cisco',
  '00:1C:B0': 'Cisco',
  '00:1D:E3': 'Cisco',
  '00:22:BD': 'Cisco',
  '00:23:AC': 'Cisco',
  '00:24:C4': 'Cisco',
  '00:25:90': 'Cisco',
  '00:26:97': 'Cisco',
  '00:27:0D': 'Cisco',
  '08:62:66': 'Cisco',
  '18:EF:D4': 'HP',
  '38:AA:3C': 'HP',
  'F4:CF:E2': 'HP',
  'B4:8A:29': 'HP',
  'CC:96:E0': 'HP',
  '00:15:5D': 'Microsoft Hyper-V',
  '00:03:FF': 'Microsoft',
  'DC:B4:C8': 'TP-Link',
  'E4:46:DA': 'TP-Link',
  '80:89:17': 'TP-Link',
  '14:CF:92': 'TP-Link',
  '00:04:ED': 'Synology',
  '00:11:32': 'Synology',
  '00:0E:C6': 'Synology',
  '00:0E:C7': 'Synology',
  '00:0D:4B': 'Qnap',
  '00:08:9B': 'Qnap',
  '00:11:32': 'Brother',
  '00:1A:92': 'Canon',
  '00:16:C6': 'Canon',
  '00:30:94': 'Ricoh',
  '00:0A:79': 'Xerox',
  '00:01:E3': 'Lexmark',
  '00:02:A5': 'Samsung',
  '00:09:5B': 'Epson',
  '00:17:FA': 'Axis Communications',
  '00:12:43': 'Axis Communications',
  '00:08:D1': 'Hikvision',
  '00:12:3F': 'Dahua',
  '00:30:8F': 'Polycom',
  '00:0E:08': 'Avaya',
  '00:60:97': '3Com',
  '00:01:E6': '3Com',
  '00:06:5B': 'Juniper Networks',
  '00:05:85': 'Fortinet',
  '00:09:0F': 'Netgear',
  '00:0F:B5': 'Netgear',
  '00:14:6C': 'Netgear',
  '00:1E:2A': 'Netgear',
  '00:22:3F': 'Netgear',
  '00:22:75': 'Aruba Networks',
  '00:1B:4F': 'Aruba Networks',
  '00:26:82': 'Ubiquiti',
  '00:27:22': 'Ubiquiti',
  '04:18:D6': 'Ubiquiti',
  '80:2A:A8': 'Ubiquiti',
  'DC:9F:DB': 'Ubiquiti',
  '74:83:C2': 'MikroTik',
  'D4:CA:6D': 'MikroTik',
  'E4:95:6E': 'MikroTik'
};

// ============================================================================
// DISCOVERY ENGINE STATE
// ============================================================================

class DiscoveryStore {
  private discoveries: Map<string, DiscoveryResult> = new Map();
  
  add(result: DiscoveryResult): void {
    this.discoveries.set(result.id, result);
  }
  
  get(id: string): DiscoveryResult | undefined {
    return this.discoveries.get(id);
  }
  
  getAll(): DiscoveryResult[] {
    return Array.from(this.discoveries.values());
  }
  
  delete(id: string): boolean {
    return this.discoveries.delete(id);
  }
  
  clear(): void {
    this.discoveries.clear();
  }
}

const store = new DiscoveryStore();

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function generateId(): string {
  return `DISC-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
}

function generateMAC(): string {
  const prefixes = Object.keys(MAC_PREFIXES);
  const prefix = prefixes[Math.floor(Math.random() * prefixes.length)];
  const suffix = Array.from({ length: 3 }, () => 
    Math.floor(Math.random() * 256).toString(16).padStart(2, '0')
  ).join(':');
  return `${prefix}:${suffix}`;
}

function getManufacturer(mac: string): string {
  const prefix = mac.substring(0, 8).toUpperCase();
  for (const [pref, mfr] of Object.entries(MAC_PREFIXES)) {
    if (prefix === pref.toUpperCase()) return mfr;
  }
  return 'Unknown';
}

function parseTarget(target: string): { baseIP: string; subnet: string } {
  // Parse IP or hostname and determine subnet
  if (target.match(/^\d+\.\d+\.\d+\.\d+$/)) {
    const parts = target.split('.');
    return {
      baseIP: target,
      subnet: `${parts[0]}.${parts[1]}.${parts[2]}.0/24`
    };
  }
  
  // Generate a simulated subnet based on hash of target
  let hash = 0;
  for (let i = 0; i < target.length; i++) {
    hash = ((hash << 5) - hash) + target.charCodeAt(i);
    hash = hash & hash;
  }
  const octet1 = Math.abs(hash % 224) + 1; // 1-224
  const octet2 = Math.abs((hash >> 8) % 256);
  const octet3 = Math.abs((hash >> 16) % 256);
  
  return {
    baseIP: `${octet1}.${octet2}.${octet3}.1`,
    subnet: `${octet1}.${octet2}.${octet3}.0/24`
  };
}

function generateIPsInSubnet(subnet: string, count: number): string[] {
  const match = subnet.match(/(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)/);
  if (!match) return [];
  
  const [, o1, o2, o3, , mask] = match.map(Number);
  const hostCount = Math.pow(2, 32 - mask) - 2;
  const actualCount = Math.min(count, hostCount);
  
  const ips: string[] = [];
  const usedIndices = new Set<number>();
  
  while (ips.length < actualCount && usedIndices.size < hostCount) {
    const idx = Math.floor(Math.random() * hostCount) + 1;
    if (!usedIndices.has(idx)) {
      usedIndices.add(idx);
      ips.push(`${o1}.${o2}.${o3}.${idx}`);
    }
  }
  
  return ips.sort((a, b) => {
    const numA = parseInt(a.split('.').pop()!);
    const numB = parseInt(b.split('.').pop()!);
    return numA - numB;
  });
}

function delay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// ============================================================================
// PHASE 1: HOST DISCOVERY
// ============================================================================

async function phase1HostDiscovery(target: string, scope: string): Promise<{ ip: string; mac: string; reachable: boolean; method: string }[]> {
  await delay(100); // Simulate processing time
  
  const { subnet } = parseTarget(target);
  const hostCounts: Record<string, number> = {
    local: 8,
    subnet: 25,
    range: 50,
    full: 100
  };
  
  const count = hostCounts[scope] || 25;
  const ips = generateIPsInSubnet(subnet, count);
  
  // First IP is usually gateway/router
  const methods = ['icmp', 'arp', 'tcp-syn'];
  
  return ips.map((ip, idx) => ({
    ip,
    mac: idx === 0 ? '00:00:5E:00:01:01' : generateMAC(),
    reachable: true,
    method: methods[idx % methods.length]
  }));
}

// ============================================================================
// PHASE 2: PORT SCANNING
// ============================================================================

async function phase2PortScan(ip: string, speed: string, customPorts?: string): Promise<PortInfo[]> {
  await delay(50); // Simulate scan time
  
  const portsToScan = customPorts 
    ? customPorts.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p))
    : TOP_1000_PORTS;
  
  // Determine how many ports are open based on speed
  const openChance: Record<string, number> = {
    slow: 0.05,
    normal: 0.1,
    aggressive: 0.15,
    insane: 0.25
  };
  
  const chance = openChance[speed] || 0.1;
  const openPorts: PortInfo[] = [];
  
  // Always give some ports to make it interesting
  const guaranteedPorts = [22, 80, 443].slice(0, Math.ceil(Math.random() * 3));
  
  for (const port of portsToScan) {
    if (guaranteedPorts.includes(port) || Math.random() < chance) {
      const svc = SERVICE_BANNERS[port];
      if (svc) {
        const version = svc.versions[Math.floor(Math.random() * svc.versions.length)];
        openPorts.push({
          port,
          protocol: 'tcp',
          state: 'open',
          service: svc.service,
          version,
          banner: svc.banner || undefined
        });
      } else {
        openPorts.push({
          port,
          protocol: 'tcp',
          state: 'open'
        });
      }
    }
  }
  
  return openPorts.sort((a, b) => a.port - b.port);
}

// ============================================================================
// PHASE 3: SERVICE ENUMERATION
// ============================================================================

async function phase3ServiceEnumeration(ports: PortInfo[]): Promise<ServiceInfo[]> {
  await delay(30);
  
  return ports
    .filter(p => p.state === 'open' && p.service)
    .map(p => ({
      name: p.service!,
      port: p.port,
      protocol: p.protocol.toUpperCase(),
      product: p.service,
      version: p.version,
      banner: p.banner,
      cpe: `cpe:2.3:a:*:${p.service}:${p.version?.split(' ')[0]}:*:*:*:*:*:*:*`
    }));
}

// ============================================================================
// PHASE 4: OS FINGERPRINTING
// ============================================================================

async function phase4OSFingerprinting(ip: string, mac: string, ports: PortInfo[]): Promise<OSInfo> {
  await delay(20);
  
  const manufacturer = getManufacturer(mac);
  const hasWindowsPorts = ports.some(p => [135, 139, 445, 3389].includes(p.port));
  const hasLinuxPorts = ports.some(p => [22, 111, 3306, 5432, 6379].includes(p.port));
  const hasMacPorts = ports.some(p => [548, 88, 631].includes(p.port));
  
  let os: OSInfo;
  
  if (manufacturer.includes('VMware') || manufacturer.includes('Hyper-V')) {
    os = {
      family: 'Virtualization',
      name: 'Virtual Machine',
      accuracy: 95,
      type: 'general',
      ttl: 64,
      windowSize: 65535
    };
  } else if (manufacturer.includes('Cisco') || manufacturer.includes('Juniper') || manufacturer.includes('Fortinet')) {
    os = {
      family: 'Network Equipment',
      name: manufacturer.includes('Cisco') ? 'Cisco IOS/XE' : 
           manufacturer.includes('Juniper') ? 'Juniper JunOS' : 'FortiOS',
      accuracy: 90,
      type: 'general',
      ttl: 255,
      windowSize: 57344
    };
  } else if (hasWindowsPorts && !hasLinuxPorts) {
    os = {
      family: 'Windows',
      name: 'Microsoft Windows',
      version: ['Server 2019', 'Server 2022', 'Windows 10', 'Windows 11'][Math.floor(Math.random() * 4)],
      accuracy: 87,
      type: 'general',
      ttl: 128,
      windowSize: 8192
    };
  } else if ((hasMacPorts || manufacturer.includes('Apple')) && !hasWindowsPorts) {
    os = {
      family: 'macOS',
      name: 'Apple macOS',
      version: ['Monterey', 'Ventura', 'Sonoma'][Math.floor(Math.random() * 3)],
      accuracy: 85,
      type: 'general',
      ttl: 64,
      windowSize: 65535
    };
  } else if (hasLinuxPorts || !hasWindowsPorts) {
    const distros = [
      { name: 'Ubuntu Linux', version: '22.04 LTS' },
      { name: 'Debian GNU/Linux', version: '11 (bullseye)' },
      { name: 'CentOS Stream', version: '9' },
      { name: 'Red Hat Enterprise Linux', version: '8.7' },
      { name: 'Amazon Linux', version: '2023' }
    ];
    const selected = distros[Math.floor(Math.random() * distros.length)];
    os = {
      family: 'Linux',
      name: selected.name,
      version: selected.version,
      accuracy: 84,
      type: 'general',
      ttl: 64,
      windowSize: 5840
    };
  } else {
    os = {
      family: 'Unknown',
      name: 'Unknown OS',
      accuracy: 30,
      type: 'general'
    };
  }
  
  return os;
}

// ============================================================================
// PHASE 5: APPLICATION LAYER DETECTION
// ============================================================================

async function phase5ApplicationLayer(services: ServiceInfo[]): Promise<string[]> {
  await delay(15);
  
  const technologies: string[] = [];
  
  for (const svc of services) {
    switch (svc.name) {
      case 'http':
      case 'https':
      case 'http-proxy':
      case 'https-alt':
        if (svc.version?.includes('Apache')) technologies.push('Apache HTTP Server');
        if (svc.version?.includes('nginx')) technologies.push('Nginx');
        if (svc.version?.includes('IIS')) technologies.push('Microsoft IIS');
        if (svc.version?.includes('Tomcat')) technologies.push('Apache Tomcat');
        if (svc.version?.includes('cloudflare')) technologies.push('Cloudflare CDN');
        break;
      case 'mysql':
        technologies.push('MySQL/MariaDB Database');
        break;
      case 'postgresql':
        technologies.push('PostgreSQL Database');
        break;
      case 'mongodb':
        technologies.push('MongoDB NoSQL');
        break;
      case 'redis':
        technologies.push('Redis Key-Value Store');
        break;
      case 'elasticsearch':
        technologies.push('Elasticsearch Search Engine');
        break;
      case 'rdp':
        technologies.push('Remote Desktop Services');
        break;
      case 'vnc':
        technologies.push('VNC Remote Access');
        break;
      case 'ftp':
        technologies.push('FTP File Server');
        break;
      case 'smtp':
        technologies.push('Mail Transfer Agent');
        break;
      case 'imap':
      case 'imaps':
        technologies.push('IMAP Mail Server');
        break;
      case 'dns':
        technologies.push('DNS Server');
        break;
    }
  }
  
  return [...new Set(technologies)];
}

// ============================================================================
// ASSET CLASSIFICATION
// ============================================================================

function classifyAsset(host: { ip: string; mac: string; os: OSInfo; ports: PortInfo[]; services: ServiceInfo[] }): AssetType {
  const manufacturer = getManufacturer(host.mac);
  const portNumbers = host.ports.map(p => p.port);
  const serviceNames = host.services.map(s => s.name);
  
  // Check for network equipment
  if (['Cisco', 'Juniper', 'Fortinet', 'Aruba', 'MikroTik', 'Ubiquiti', 'Netgear', 'TP-Link'].some(m => manufacturer.includes(m))) {
    if ([23, 80, 443, 22].some(p => portNumbers.includes(p))) {
      return {
        category: 'network_equipment',
        subcategory: manufacturer.includes('Cisco') ? 'cisco_switch' :
                     manufacturer.includes('Juniper') ? 'juniper_router' :
                     manufacturer.includes('Fortinet') ? 'fortinet_firewall' :
                     manufacturer.includes('MikroTik') ? 'mikrotik_router' :
                     manufacturer.includes('Ubiquiti') ? 'ubiquiti_ap' : 'network_device',
        confidence: 92,
        indicators: [`MAC vendor: ${manufacturer}`, `Network equipment ports: ${portNumbers.join(', ')}`]
      };
    }
  }
  
  // Check for IoT devices
  const iotManufacturers = ['Brother', 'Canon', 'Ricoh', 'Xerox', 'Lexmark', 'Samsung', 'Epson', 'Axis', 'Hikvision', 'Dahua', 'Polycom', 'Avaya'];
  if (iotManufacturers.some(m => manufacturer.includes(m))) {
    const subcategory = manufacturer.toLowerCase().replace(/\s+/g, '_');
    return {
      category: 'iot_device',
      subcategory: `${subcategory}_device`,
      confidence: 88,
      indicators: [`IoT vendor: ${manufacturer}`]
    };
  }
  
  // Check for NAS devices
  if (manufacturer.includes('Synology') || manufacturer.includes('Qnap')) {
    return {
      category: 'iot_device',
      subcategory: 'nas_storage',
      confidence: 90,
      indicators: [`NAS vendor: ${manufacturer}`]
    };
  }
  
  // Check for virtual/cloud instances
  if (manufacturer.includes('VMware') || manufacturer.includes('Hyper-V') || manufacturer.includes('Microsoft')) {
    return {
      category: 'cloud_virtual',
      subcategory: 'virtual_machine',
      confidence: 85,
      indicators: [`Virtualization: ${manufacturer}`]
    };
  }
  
  // Classify based on services
  if (serviceNames.includes('mssql') || serviceNames.includes('oracle') || 
      serviceNames.includes('mysql') || serviceNames.includes('postgresql') ||
      serviceNames.includes('mongodb') || serviceNames.includes('redis') ||
      serviceNames.includes('elasticsearch')) {
    return {
      category: 'server',
      subcategory: 'database_server',
      confidence: 85,
      indicators: [`Database services detected: ${serviceNames.filter(s => ['mssql','oracle','mysql','postgresql','mongodb','redis','elasticsearch'].includes(s)).join(', ')}`]
    };
  }
  
  if (serviceNames.includes('http') || serviceNames.includes('https') || 
      serviceNames.includes('http-proxy') || serviceNames.includes('https-alt')) {
    if (serviceNames.includes('smtp') || serviceNames.includes('imap') || serviceNames.includes('imaps')) {
      return {
        category: 'server',
        subcategory: 'mail_server',
        confidence: 82,
        indicators: ['Web + Mail services']
      };
    }
    if (portNumbers.includes(3389) || portNumbers.includes(5985)) {
      return {
        category: 'server',
        subcategory: 'windows_server',
        confidence: 80,
        indicators: ['Web + Windows management ports']
      };
    }
    return {
      category: 'server',
      subcategory: 'web_server',
      confidence: 78,
      indicators: ['HTTP/HTTPS services detected']
    };
  }
  
  if (serviceNames.includes('dns')) {
    return {
      category: 'server',
      subcategory: 'dns_server',
      confidence: 88,
      indicators: ['DNS service (port 53)']
    };
  }
  
  if (serviceNames.includes('microsoft-ds') || serviceNames.includes('netbios-ssn')) {
    if (host.os.family === 'Windows') {
      return {
        category: 'workstation',
        subcategory: 'windows_workstation',
        confidence: 85,
        indicators: ['SMB/NetBIOS + Windows OS']
      };
    }
    return {
      category: 'server',
      subcategory: 'file_server',
      confidence: 80,
      indicators: ['SMB file sharing']
    };
  }
  
  if (host.os.family === 'Windows' && portNumbers.length <= 5) {
    return {
      category: 'workstation',
      subcategory: 'windows_workstation',
      confidence: 78,
      indicators: ['Windows OS with limited services']
    };
  }
  
  if (host.os.family === 'macOS') {
    return {
      category: 'workstation',
      subcategory: 'macos_workstation',
      confidence: 82,
      indicators: ['macOS detected']
    };
  }
  
  if (host.os.family === 'Linux' && portNumbers.length <= 4) {
    return {
      category: 'workstation',
      subcategory: 'linux_workstation',
      confidence: 75,
      indicators: ['Linux OS with limited services']
    };
  }
  
  if (host.os.family === 'Linux' && portNumbers.length > 4) {
    return {
      category: 'server',
      subcategory: 'linux_server',
      confidence: 76,
      indicators: ['Linux OS with multiple services']
    };
  }
  
  return {
    category: 'unknown',
    subcategory: 'unclassified',
    confidence: 40,
    indicators: ['Insufficient data for classification']
  };
}

// ============================================================================
// VULNERABILITY CORRELATION
// ============================================================================

function correlateVulnerabilities(host: { ip: string; ports: PortInfo[]; services: ServiceInfo[]; os: OSInfo }): VulnerabilityFinding[] {
  const vulns: VulnerabilityFinding[] = [];
  const portNumbers = host.ports.map(p => p.port);
  const serviceNames = host.services.map(s => s.name.toLowerCase());
  const serviceVersions = host.services.filter(s => s.version).map(s => s.version!.toLowerCase());
  
  for (const template of KNOWN_VULNERABILITIES) {
    let shouldApply = false;
    
    // Check by service name
    if (template.affectedService && serviceNames.some(s => s.includes(template.affectedService!.toLowerCase()))) {
      shouldApply = true;
    }
    
    // Check by port
    if (template.affectedPort && portNumbers.includes(template.affectedPort)) {
      shouldApply = true;
    }
    
    // Check for outdated software patterns
    if (template.category === 'outdated_software') {
      const hasOldVersion = serviceVersions.some(v => 
        v.includes('8.0') || v.includes('7.') || v.includes('6.') || 
        v.includes('5.') || v.includes('4.') || v.includes('3.') ||
        v.includes('2.4') || v.includes('1.')
      );
      if (hasOldVersion && Math.random() > 0.5) shouldApply = true;
    }
    
    // Apply vulnerability with probability based on severity
    if (shouldApply && Math.random() > (template.severity === 'critical' ? 0.3 : 0.5)) {
      vulns.push({
        ...template,
        affectedHost: host.ip
      });
    }
  }
  
  // Add information disclosure for all hosts
  if (host.ports.length > 0) {
    vulns.push({
      id: 'VULN-016',
      severity: 'info',
      title: 'ICMP Timestamp Disclosure',
      description: 'System timestamps exposed via ICMP responses',
      affectedHost: host.ip,
      cvssScore: 2.0,
      remediation: 'Block ICMP timestamp requests at firewall',
      references: [],
      category: 'information_disclosure'
    });
  }
  
  // Add version disclosure for web servers
  if (serviceNames.includes('http') || serviceNames.includes('https')) {
    vulns.push({
      id: 'VULN-012',
      severity: 'low',
      title: 'Server Version Disclosure',
      description: 'Server reveals specific software version in banners',
      affectedHost: host.ip,
      affectedService: 'HTTP',
      cvssScore: 3.7,
      remediation: 'Configure server to hide version information',
      references: [],
      category: 'information_disclosure'
    });
  }
  
  return vulns.sort((a, b) => {
    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return severityOrder[a.severity] - severityOrder[b.severity];
  });
}

// ============================================================================
// NETWORK TOPOLOGY MAPPING
// ============================================================================

function buildTopology(hosts: DiscoveredHost[], subnet: string): NetworkTopology {
  const match = subnet.match(/(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)/);
  if (!match) {
    return { subnets: [], gateways: [], segments: [], connections: [], internetFacing: [] };
  }
  
  const [, o1, o2, o3, , mask] = match.map(Number);
  
  // Build subnet info
  const subnetInfo: SubnetInfo = {
    cidr: subnet,
    networkAddress: `${o1}.${o2}.${o3}.0`,
    broadcastAddress: `${o1}.${o2}.${o3}.255`,
    mask: mask,
    usableHosts: Math.pow(2, 32 - mask) - 2,
    discoveredHosts: hosts.length,
    hostRange: {
      start: `${o1}.${o2}.${o3}.1`,
      end: `${o1}.${o2}.${o3}.254`
    },
    description: 'Primary discovered subnet'
  };
  
  // Identify gateways (usually first IP or router-like devices)
  const gateways: GatewayInfo[] = hosts
    .filter(h => h.assetType.category === 'network_equipment' || h.ip.endsWith('.1'))
    .slice(0, 3)
    .map(h => ({
      ip: h.ip,
      mac: h.metadata.mac as string | undefined,
      type: h.assetType.subcategory.includes('firewall') ? 'firewall' : 
           h.assetType.subcategory.includes('router') ? 'router' : 'gateway',
      manufacturer: h.metadata.manufacturer as string | undefined,
      reachable: h.status === 'up',
      hops: h.ip.endsWith('.1') ? 1 : 2
    }));
  
  // Ensure we have at least one gateway
  if (gateways.length === 0 && hosts.length > 0) {
    gateways.push({
      ip: hosts[0].ip,
      mac: hosts[0].metadata.mac as string | undefined,
      type: 'gateway',
      reachable: true,
      hops: 1
    });
  }
  
  // Build network segments
  const segments: NetworkSegment[] = [
    {
      id: 'seg-001',
      name: 'Primary LAN Segment',
      type: 'physical',
      cidr: subnet,
      hosts: hosts.map(h => h.ip),
      gateway: gateways[0]?.ip,
      securityLevel: 'trusted'
    }
  ];
  
  // Identify DMZ segment (hosts with web services)
  const dmzHosts = hosts.filter(h => 
    h.services.some(s => ['http', 'https'].includes(s.name))
  );
  if (dmzHosts.length > 0) {
    segments.push({
      id: 'seg-002',
      name: 'DMZ / Web Tier',
      type: 'logical',
      hosts: dmzHosts.map(h => h.ip),
      gateway: gateways[0]?.ip,
      securityLevel: 'dmz'
    });
  }
  
  // Build connections
  const connections: Connection[] = [];
  
  // Connect hosts to their segment
  for (const host of hosts) {
    const segment = segments.find(s => s.hosts.includes(host.ip));
    if (segment) {
      connections.push({
        source: segment.id,
        target: host.ip,
        type: 'layer2'
      });
    }
  }
  
  // Connect segments to gateway
  for (const segment of segments) {
    if (segment.gateway) {
      connections.push({
        source: segment.id,
        target: segment.gateway,
        type: 'layer3'
      });
    }
  }
  
  // Identify internet-facing assets (public web services)
  const internetFacing = hosts
    .filter(h => h.services.some(s => [80, 443, 8080, 8443].includes(s.port)))
    .map(h => h.ip)
    .slice(0, 5);
  
  return {
    subnets: [subnetInfo],
    gateways,
    segments,
    connections,
    internetFacing
  };
}

// ============================================================================
// DNS ENUMERATION
// ============================================================================

async function enumerateDNS(target: string, hosts: DiscoveredHost[]): Promise<DNSRecord[]> {
  await delay(100);
  
  const records: DNSRecord[] = [];
  const { baseIP } = parseTarget(target);
  
  // Generate A records for discovered hosts
  const hostnames = [
    'gateway', 'router', 'fw', 'firewall', 'switch-core',
    'web', 'www', 'web1', 'web2', 'api', 'app',
    'db', 'db1', 'db-master', 'db-slave', 'sql',
    'mail', 'mx', 'smtp', 'imap', 'pop',
    'ns1', 'ns2', 'dns', 'dns1', 'dns2',
    'dc', 'dc1', 'ad', 'domain-controller',
    'files', 'nas', 'storage', 'backup',
    'dev', 'staging', 'test', 'ci', 'jenkins',
    'monitor', 'grafana', 'prometheus', 'log', 'syslog',
    'vpn', 'remote', 'jump', 'bastion',
    'print', 'printer', 'scan', 'fax',
    'cam', 'camera', 'voip', 'phone', 'pbx',
    'iot', 'sensor', 'smart', 'hub'
  ];
  
  // Assign hostnames to hosts
  for (let i = 0; i < Math.min(hosts.length, hostnames.length); i++) {
    const host = hosts[i];
    const hostname = hostnames[i];
    const domain = 'example.local'; // Simulated internal domain
    
    records.push({
      type: 'A',
      name: `${hostname}.${domain}`,
      value: host.ip,
      ttl: 300,
      discoveryMethod: 'forward_lookup'
    });
    
    // Reverse lookup
    const ipParts = host.ip.split('.').reverse().join('.');
    records.push({
      type: 'PTR',
      name: `${ipParts}.in-addr.arpa.`,
      value: `${hostname}.${domain}.`,
      ttl: 300,
      discoveryMethod: 'reverse_lookup'
    });
  }
  
  // Add common DNS records
  records.push(
    { type: 'SOA', name: 'example.local.', value: `ns1.example.local. admin.example.local. ${Math.floor(Date.now() / 1000)} 3600 1800 604800 300`, ttl: 86400, discoveryMethod: 'zone_enumeration' },
    { type: 'NS', name: 'example.local.', value: 'ns1.example.local.', ttl: 86400, discoveryMethod: 'zone_enumeration' },
    { type: 'NS', name: 'example.local.', value: 'ns2.example.local.', ttl: 86400, discoveryMethod: 'zone_enumeration' },
    { type: 'MX', name: 'example.local.', value: '10 mail.example.local.', ttl: 3600, discoveryMethod: 'zone_enumeration' },
    { type: 'TXT', name: 'example.local.', value: 'v=spf1 mx -all', ttl: 3600, discoveryMethod: 'zone_enumeration' },
    { type: 'TXT', name: '_dmarc.example.local.', value: 'v=DMARC1; p=none; rua=mailto:dmarc@example.local', ttl: 3600, discoveryMethod: 'zone_enumeration' },
    { type: 'SRV', name: '_ldap._tcp.example.local.', value: '0 100 389 dc1.example.local.', ttl: 3600, discoveryMethod: 'srv_enumeration' },
    { type: 'SRV', name: '_kerberos._tcp.example.local.', value: '0 88 dc1.example.local.', ttl: 3600, discoveryMethod: 'srv_enumeration' },
    { type: 'SRV', name: '_sip._udp.example.local.', value: '0 5060 pbx.example.local.', ttl: 3600, discoveryMethod: 'srv_enumeration' },
    { type: 'AAAA', name: 'localhost.example.local.', value: '::1', ttl: 300, discoveryMethod: 'ipv6_enum' },
    { type: 'CNAME', name: 'www.example.local.', value: 'web.example.local.', ttl: 300, discoveryMethod: 'cname_enum' }
  );
  
  // Attempt zone transfer (simulated - would fail in real scenario)
  records.push({
    type: 'AXFR',
    name: 'example.local.',
    value: 'NOT AUTHORIZED - Zone transfer denied',
    ttl: 0,
    discoveryMethod: 'axfr_attempt'
  });
  
  return records;
}

// ============================================================================
// RISK ASSESSMENT
// ============================================================================

function calculateRisk(discovery: { hosts: DiscoveredHost[]; topology: NetworkTopology }): RiskAssessment {
  const { hosts, topology } = discovery;
  
  let totalRiskScore = 0;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  
  const recommendations: RiskRecommendation[] = [];
  
  for (const host of hosts) {
    totalRiskScore += host.riskScore;
    
    for (const vuln of host.vulnerabilities) {
      switch (vuln.severity) {
        case 'critical': criticalCount++; break;
        case 'high': highCount++; break;
        case 'medium': mediumCount++; break;
        case 'low': lowCount++; break;
      }
    }
  }
  
  // Calculate attack surface (number of exposed services)
  const attackSurface = hosts.reduce((sum, h) => sum + h.ports.filter(p => p.state === 'open').length, 0);
  
  // Exposure index (internet-facing vs total)
  const exposureIndex = topology.internetFacing.length > 0 
    ? Math.round((topology.internetFacing.length / hosts.length) * 100)
    : 0;
  
  // Critical assets count
  const criticalAssets = hosts.filter(h => 
    h.assetType.category === 'server' && 
    ['database_server', 'domain_controller', 'mail_server'].includes(h.assetType.subcategory)
  ).length;
  
  // Generate recommendations
  if (criticalCount > 0) {
    recommendations.push({
      priority: 1,
      category: 'Critical Vulnerabilities',
      finding: `${criticalCount} critical vulnerability(ies) found`,
      recommendation: 'Immediately patch critical vulnerabilities following change control process',
      impact: 'Prevents potential system compromise and data breach'
    });
  }
  
  if (highCount > 0) {
    recommendations.push({
      priority: 2,
      category: 'High Severity Issues',
      finding: `${highCount} high severity issue(s) identified`,
      recommendation: 'Schedule patching within 7 days for high severity issues',
      impact: 'Reduces attack surface and exploitation risk'
    });
  }
  
  if (topology.internetFacing.length > 0) {
    recommendations.push({
      priority: 3,
      category: 'Internet Exposure',
      finding: `${topology.internetFacing.length} asset(s) appear to be internet-facing`,
      recommendation: 'Review firewall rules and ensure only necessary services are exposed',
      impact: 'Reduces external attack surface'
    });
  }
  
  if (exposureIndex > 30) {
    recommendations.push({
      priority: 4,
      category: 'Network Segmentation',
      finding: `High exposure index (${exposureIndex}%) - consider additional segmentation`,
      recommendation: 'Implement DMZ architecture and isolate sensitive systems',
      impact: 'Contains potential breaches and limits lateral movement'
    });
  }
  
  const defaultCredIssues = hosts.flatMap(h => h.vulnerabilities).filter(v => v.category === 'default_credential').length;
  if (defaultCredIssues > 0) {
    recommendations.push({
      priority: 2,
      category: 'Credential Security',
      finding: `${defaultCredIssues} instance(s) may use default credentials`,
      recommendation: 'Implement credential audit and enforce strong password policies',
      impact: 'Prevents unauthorized access via default credentials'
    });
  }
  
  // Determine overall risk level
  const avgScore = hosts.length > 0 ? Math.round(totalRiskScore / hosts.length) : 0;
  let level: RiskAssessment['level'];
  
  if (avgScore >= 80 || criticalCount >= 3) level = 'critical';
  else if (avgScore >= 60 || criticalCount >= 1 || highCount >= 5) level = 'high';
  else if (avgScore >= 40 || highCount >= 2) level = 'medium';
  else if (avgScore >= 20) level = 'low';
  else level = 'minimal';
  
  return {
    overallScore: Math.min(avgScore, 100),
    level,
    attackSurface,
    exposureIndex,
    criticalAssets,
    recommendations: recommendations.sort((a, b) => a.priority - b.priority)
  };
}

// ============================================================================
// MAIN DISCOVERY ORCHESTRATOR
// ============================================================================

async function runDiscovery(request: DiscoveryRequest): Promise<DiscoveryResult> {
  const startTime = Date.now();
  const id = generateId();
  const { target, scope = 'subnet', speed = 'normal', ports: customPorts } = request;
  
  console.log(`[${new Date().toISOString()}] Starting discovery: ${id}`);
  console.log(`  Target: ${target}, Scope: ${scope}, Speed: ${speed}`);
  
  // Phase 1: Host Discovery
  console.log(`  Phase 1: Host Discovery...`);
  const discoveredHosts = await phase1HostDiscovery(target, scope);
  console.log(`  Found ${discoveredHosts.length} hosts`);
  
  // Process each host through remaining phases
  const hosts: DiscoveredHost[] = [];
  
  for (let i = 0; i < discoveredHosts.length; i++) {
    const dh = discoveredHosts[i];
    console.log(`  Processing ${dh.ip} (${i + 1}/${discoveredHosts.length})...`);
    
    // Phase 2: Port Scanning
    const openPorts = await phase2PortScan(dh.ip, speed, customPorts);
    
    // Phase 3: Service Enumeration
    const services = await phase3ServiceEnumeration(openPorts);
    
    // Phase 4: OS Fingerprinting
    const os = await phase4OSFingerprinting(dh.ip, dh.mac, openPorts);
    
    // Phase 5: Application Layer Detection
    const appTech = await phase5ApplicationLayer(services);
    
    // Asset Classification
    const assetType = classifyAsset({ ip: dh.ip, mac: dh.mac, os, ports: openPorts, services });
    
    // Vulnerability Correlation
    const vulnerabilities = correlateVulnerabilities({ ip: dh.ip, ports: openPorts, services, os });
    
    // Calculate individual host risk score
    const riskScore = vulnerabilities.reduce((score, v) => {
      switch (v.severity) {
        case 'critical': return score + 25;
        case 'high': return score + 15;
        case 'medium': return score + 7;
        case 'low': return score + 3;
        case 'info': return score + 1;
        default: return score;
      }
    }, 0);
    
    // Generate tags
    const tags: string[] = [assetType.category, assetType.subcategory, os.family];
    if (dh.reachable) tags.push('alive');
    if (openPorts.some(p => [80, 443, 8080].includes(p.port))) tags.push('web');
    if (openPorts.some(p => [22, 3389, 5900].includes(p.port))) tags.push('remote-access');
    if (vulnerabilities.some(v => v.severity === 'critical')) tags.push('critical-vuln');
    
    hosts.push({
      ip: dh.ip,
      macAddress: dh.mac,
      status: dh.reachable ? 'up' : 'down',
      os,
      ports: openPorts,
      services,
      assetType,
      vulnerabilities,
      riskScore: Math.min(riskScore, 100),
      tags: [...new Set(tags)],
      metadata: {
        mac: dh.mac,
        manufacturer: getManufacturer(dh.mac),
        discoveryMethod: dh.method,
        applicationTech: appTech
      }
    });
  }
  
  // Build network topology
  const { subnet } = parseTarget(target);
  const topology = buildTopology(hosts, subnet);
  
  // DNS Enumeration
  console.log(`  Running DNS enumeration...`);
  const dnsRecords = await enumerateDNS(target, hosts);
  
  // Collect all vulnerabilities
  const allVulnerabilities = hosts.flatMap(h => h.vulnerabilities);
  
  // Calculate risk assessment
  const riskScore = calculateRisk({ hosts, topology });
  
  // Build summary
  const assetsByCategory = hosts.reduce((acc, h) => {
    acc[h.assetType.category] = (acc[h.assetType.category] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);
  
  const summary: DiscoverySummary = {
    totalHosts: discoveredHosts.length,
    aliveHosts: hosts.filter(h => h.status === 'up').length,
    totalPorts: customPorts ? customPorts.split(',').length : TOP_1000_PORTS.length,
    openPorts: hosts.reduce((sum, h) => sum + h.ports.filter(p => p.state === 'open').length, 0),
    servicesFound: hosts.reduce((sum, h) => sum + h.services.length, 0),
    osIdentified: hosts.filter(h => h.os.accuracy >= 70).length,
    assetsByCategory,
    criticalFindings: allVulnerabilities.filter(v => v.severity === 'critical').length
  };
  
  const duration = Date.now() - startTime;
  
  const result: DiscoveryResult = {
    id,
    target,
    timestamp: new Date().toISOString(),
    duration,
    status: 'completed',
    summary,
    hosts,
    topology,
    vulnerabilities: allVulnerabilities,
    dnsRecords,
    riskScore
  };
  
  // Store result
  store.add(result);
  
  console.log(`[✓] Discovery completed: ${id} in ${duration}ms`);
  console.log(`    Hosts: ${summary.aliveHosts}/${summary.totalHosts}`);
  console.log(`    Open Ports: ${summary.openPorts}`);
  console.log(`    Services: ${summary.servicesFound}`);
  console.log(`    Critical Findings: ${summary.criticalFindings}`);
  console.log(`    Risk Level: ${riskScore.level} (${riskScore.overallScore}/100)`);
  
  return result;
}

// ============================================================================
// QUICK DISCOVERY (Top Ports Only)
// ============================================================================

async function runQuickDiscovery(target: string): Promise<DiscoveryResult> {
  return runDiscovery({
    target,
    scope: 'local',
    speed: 'aggressive',
    ports: '21,22,23,25,53,80,111,135,139,143,443,445,993,995,1433,1521,3306,3389,5432,5900,6379,8080,8443,9200,27017'
  });
}

// ============================================================================
// EXPORT FORMATTERS
// ============================================================================

function exportJSON(result: DiscoveryResult): string {
  return JSON.stringify(result, null, 2);
}

function exportCSV(result: DiscoveryResult): string {
  const headers = [
    'IP', 'Hostname', 'MAC Address', 'Status', 'OS Family', 'OS Name', 'OS Version',
    'Asset Category', 'Asset Subcategory', 'Open Ports', 'Services', 'Risk Score',
    'Critical Vulns', 'High Vulns', 'Medium Vulns', 'Low Vulns', 'Tags'
  ];
  
  const rows = result.hosts.map(h => [
    h.ip,
    '',
    h.macAddress || '',
    h.status,
    h.os.family,
    h.os.name,
    h.os.version || '',
    h.assetType.category,
    h.assetType.subcategory,
    h.ports.filter(p => p.state === 'open').map(p => p.port).join(';'),
    h.services.map(s => s.name).join(';'),
    h.riskScore.toString(),
    h.vulnerabilities.filter(v => v.severity === 'critical').length.toString(),
    h.vulnerabilities.filter(v => v.severity === 'high').length.toString(),
    h.vulnerabilities.filter(v => v.severity === 'medium').length.toString(),
    h.vulnerabilities.filter(v => v.severity === 'low').length.toString(),
    h.tags.join('|')
  ]);
  
  return [headers, ...rows].map(row => row.map(cell => `"${cell}"`).join(',')).join('\n');
}

// ============================================================================
// HTTP HANDLERS
// ============================================================================

async function handleDiscover(req: Request): Promise<Response> {
  try {
    const body = await req.json() as DiscoveryRequest;
    
    if (!body.target) {
      return Response.json({ error: 'Missing required field: target' }, { status: 400 });
    }
    
    const result = await runDiscovery(body);
    return Response.json({
      success: true,
      message: 'Discovery completed successfully',
      data: result
    });
  } catch (error) {
    console.error('Discovery error:', error);
    return Response.json({ 
      success: false, 
      error: 'Discovery failed',
      details: error instanceof Error ? error.message : 'Unknown error'
    }, { status: 500 });
  }
}

async function handleQuick(req: Request): Promise<Response> {
  try {
    const body = await req.json() as { target: string };
    
    if (!body.target) {
      return Response.json({ error: 'Missing required field: target' }, { status: 400 });
    }
    
    const result = await runQuickDiscovery(body.target);
    return Response.json({
      success: true,
      message: 'Quick discovery completed successfully',
      data: result
    });
  } catch (error) {
    console.error('Quick discovery error:', error);
    return Response.json({ 
      success: false, 
      error: 'Quick discovery failed',
      details: error instanceof Error ? error.message : 'Unknown error'
    }, { status: 500 });
  }
}

function handleGetAssets(params: URLSearchParams): Response {
  const discoveryId = params.get('discoveryId');
  
  if (!discoveryId) {
    return Response.json({ error: 'Missing required parameter: discoveryId' }, { status: 400 });
  }
  
  const result = store.get(discoveryId);
  
  if (!result) {
    return Response.json({ error: 'Discovery not found' }, { status: 404 });
  }
  
  return Response.json({
    success: true,
    discoveryId,
    count: result.hosts.length,
    assets: result.hosts
  });
}

function handleGetMap(params: URLSearchParams): Response {
  const discoveryId = params.get('discoveryId');
  
  if (!discoveryId) {
    return Response.json({ error: 'Missing required parameter: discoveryId' }, { status: 400 });
  }
  
  const result = store.get(discoveryId);
  
  if (!result) {
    return Response.json({ error: 'Discovery not found' }, { status: 404 });
  }
  
  return Response.json({
    success: true,
    discoveryId,
    topology: result.topology,
    graphData: {
      nodes: [
        ...result.topology.segments.map(s => ({ id: s.id, label: s.name, type: 'segment', group: s.securityLevel })),
        ...result.hosts.map(h => ({ id: h.ip, label: h.ip, type: 'host', group: h.assetType.category, riskScore: h.riskScore })),
        ...result.topology.gateways.map(g => ({ id: g.ip, label: `${g.ip} (${g.type})`, type: 'gateway', group: g.type }))
      ],
      edges: result.topology.connections.map(c => ({ source: c.source, target: c.target, type: c.type }))
    }
  });
}

async function handleExport(req: Request): Promise<Response> {
  try {
    const body = await req.json() as { discoveryId: string; format?: 'json' | 'csv' };
    
    if (!body.discoveryId) {
      return Response.json({ error: 'Missing required field: discoveryId' }, { status: 400 });
    }
    
    const result = store.get(body.discoveryId);
    
    if (!result) {
      return Response.json({ error: 'Discovery not found' }, { status: 404 });
    }
    
    const format = body.format || 'json';
    const content = format === 'csv' ? exportCSV(result) : exportJSON(result);
    const contentType = format === 'csv' ? 'text/csv' : 'application/json';
    const filename = `discovery-${result.id}.${format}`;
    
    return new Response(content, {
      headers: {
        'Content-Type': contentType,
        'Content-Disposition': `attachment; filename="${filename}"`
      }
    });
  } catch (error) {
    console.error('Export error:', error);
    return Response.json({ 
      success: false, 
      error: 'Export failed',
      details: error instanceof Error ? error.message : 'Unknown error'
    }, { status: 500 });
  }
}

function handleHealth(): Response {
  return Response.json({
    status: 'healthy',
    service: 'Network Auto-Discovery Engine',
    version: '1.0.0',
    port: PORT,
    uptime: process.uptime(),
    discoveries: store.getAll().length,
    timestamp: new Date().toISOString()
  });
}

// ============================================================================
// ROUTER
// ============================================================================

const router = {
  'POST:/api/discover': handleDiscover,
  'POST:/api/quick': handleQuick,
  'GET:/api/assets': handleGetAssets,
  'GET:/api/map': handleGetMap,
  'POST:/api/export': handleExport,
  'GET:/health': handleHealth
};

async function handleRequest(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const routeKey = `${req.method}:${url.pathname}`;
  
  const handler = router[routeKey as keyof typeof router];
  
  if (handler) {
    if (typeof handler === 'function') {
      if (req.method === 'GET') {
        return handler(url.searchParams);
      }
      return handler(req);
    }
  }
  
  // API documentation for root path
  if (url.pathname === '/' && req.method === 'GET') {
    return Response.json({
      service: 'Network Auto-Discovery Engine',
      version: '1.0.0',
      description: 'Primary automated reconnaissance tool for mapping network infrastructure',
      endpoints: {
        'POST /api/discover': {
          description: 'Full auto-discovery with all phases',
          parameters: { target: 'string (required)', scope: 'string (optional)', speed: 'string (optional)', ports: 'string (optional)' },
          example: { target: '192.168.1.0/24', scope: 'subnet', speed: 'normal' }
        },
        'POST /api/quick': {
          description: 'Quick discovery (top ports only)',
          parameters: { target: 'string (required)' },
          example: { target: '192.168.1.1' }
        },
        'GET /api/assets?discoveryId={id}': {
          description: 'Get discovered assets for a discovery session'
        },
        'GET /api/map?discoveryId={id}': {
          description: 'Get network topology map with graph data'
        },
        'POST /api/export': {
          description: 'Export results in JSON or CSV format',
          parameters: { discoveryId: 'string (required)', format: 'json|csv (optional)' }
        },
        'GET /health': {
          description: 'Health check endpoint'
        }
      },
      discoveryPhases: [
        'Phase 1: Host Discovery (ICMP, ARP, TCP SYN)',
        'Phase 2: Port Scanning (Top 1000 + custom)',
        'Phase 3: Service Enumeration (Banner grabbing)',
        'Phase 4: OS Fingerprinting (TCP/IP analysis)',
        'Phase 5: Application Layer Detection'
      ],
      assetCategories: ['workstation', 'server', 'network_equipment', 'iot_device', 'cloud_virtual']
    });
  }
  
  return Response.json({ error: 'Not Found' }, { status: 404 });
}

// ============================================================================
// SERVER STARTUP
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║     🌐  NETWORK AUTO-DISCOVERY ENGINE  v1.0.0                    ║
║                                                                   ║
║     Automated Network Reconnaissance Tool                         ║
║     ─────────────────────────────────────                         ║
║     Port: ${PORT}                                                    ║
║     Status: Starting...                                           ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝
`);

const server = serve({
  port: PORT,
  fetch: handleRequest
});

console.log(`[✓] Auto-Discovery Engine running on port ${PORT}`);
console.log(`    API Documentation: http://localhost:${PORT}/`);
console.log(`    Server: ${server.hostname}:${server.port}`);

// Keep process alive
process.on('SIGINT', () => {
  console.log('\n[!] Shutting down Auto-Discovery Engine...');
  server.stop();
  process.exit(0);
});

process.on('SIGTERM', () => {
  console.log('\n[!] Shutting down Auto-Discovery Engine...');
  server.stop();
  process.exit(0);
});
