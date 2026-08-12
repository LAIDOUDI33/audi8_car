/**
 * ============================================================================
 * NATIVE SERVICE FINGERPRINTER ENGINE
 * ============================================================================
 * 
 * 100% Self-Contained Implementation
 * NO external tools or databases
 * 
 * Features:
 * - Banner grabbing and analysis
 * - Regex-based signature matching against internal database
 * - Service version detection
 * - OS fingerprinting hints
 * - SSL/TLS certificate analysis
 * - CPE (Common Platform Enumeration) generation
 * 
 * Author: Enterprise Security Audit Platform
 * Version: 1.0.0
 * ============================================================================
 */

import { createConnection, Socket } from 'net';
import { EventEmitter } from 'events';
// Bun-compatible TLS import
import { connect as tlsConnect, type TLSSocket as TlsSocketType } from 'tls';

// Type alias for compatibility
type TlsSocket = TlsSocketType;

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

export interface ServiceSignature {
  id: string;
  service: string;
  product?: string;
  versionPattern?: string;
  bannerRegex: RegExp;
  confidence: number;
  cpeIdentifier?: string;
  category?: string;
  description?: string;
  defaultPorts?: number[];
  knownCves?: string[];
}

export interface FingerprintResult {
  target: string;
  ip: string;
  port: number;
  protocol: 'tcp' | 'udp';
  
  // Raw data
  rawBanner: string;
  
  // Matched fingerprint
  service: string;
  product: string;
  version: string;
  confidence: number;
  cpe?: string;
  
  // Additional info
  osGuess?: string;
  description?: string;
  knownVulnerabilities: string[];
  
  // TLS specific (if applicable)
  tlsInfo?: TlsInfo;
  
  timestamp: Date;
}

export interface TlsInfo {
  version: string;
  cipher: string;
  protocol: string;
  certificate: CertificateInfo;
  vulnerabilities: string[];
}

export interface CertificateInfo {
  subject: string;
  issuer: string;
  serialNumber: string;
  validFrom: Date;
  validTo: Date;
  fingerprints: { sha256: string; sha1: string };
  isExpired: boolean;
  isSelfSigned: boolean;
  altNames: string[];
}

export interface FingerprintConfig {
  /** Timeout for banner grab in ms */
  timeout?: number;
  /** Whether to analyze TLS certificates */
  analyzeTls?: boolean;
  /** Maximum banner length to capture */
  maxBannerLength?: number;
  /** Whether to send probes for ambiguous services */
  aggressiveDetection?: boolean;
}

// ============================================================================
// SERVICE SIGNATURE DATABASE
// ============================================================================

/**
 * Comprehensive service signature database
 * Each entry contains regex patterns to match against banners
 * This is a self-contained database - no external dependencies
 */
const SERVICE_SIGNATURES: Omit<ServiceSignature, 'id' | 'bannerRegex'>[] = [
  // ========== WEB SERVERS ==========
  {
    service: 'http',
    product: 'Apache',
    bannerRegex: /^(?:HTTP\/\d\.\d \d+).*?\bApache(?:\/([\d.]+))?/i,
    confidence: 0.95,
    cpeIdentifier: 'cpe:/a:apache:http_server',
    category: 'Web Server',
    description: 'Apache HTTP Server',
    defaultPorts: [80, 443, 8080, 8443],
    knownCves: ['CVE-2023-25690', 'CVE-2023-27522', 'CVE-2022-29404'],
  },
  {
    service: 'http',
    product: 'nginx',
    bannerRegex: /^(?:HTTP\/\d\.\d \d+).*?\bnginx(?:\/([\d.]+))?/i,
    confidence: 0.95,
    cpeIdentifier: 'cpe:/a:nginx:nginx',
    category: 'Web Server',
    description: 'Nginx Web Server/Reverse Proxy',
    defaultPorts: [80, 443, 8080, 8443],
    knownCves: ['CVE-2023-50438', 'CVE-2022-41742'],
  },
  {
    service: 'http',
    product: 'Microsoft-IIS',
    bannerRegex: /^(?:HTTP\/\d\.\d \d+).*?\bMicrosoft-IIS(?:\/([\d.]+))?/i,
    confidence: 0.95,
    cpeIdentifier: 'cpe:/a:microsoft:iis',
    category: 'Web Server',
    description: 'Microsoft Internet Information Services',
    defaultPorts: [80, 443],
    knownCves: ['CVE-2023-36602', 'CVE-2022-21907'],
  },
  {
    service: 'http',
    product: 'lighttpd',
    bannerRegex: /^(?:HTTP\/\d\.\d \d+).*?\blighttpd(?:\/([\d.]+))?/i,
    confidence: 0.92,
    cpeIdentifier: 'cpe:/a:lighttpd:lighttpd',
    category: 'Web Server',
    description: 'Lighttpd Web Server',
    defaultPorts: [80],
  },
  {
    service: 'http',
    product: 'Tomcat',
    bannerRegex: /(?:Apache-Coyote|Tomcat)[/-]?([\d.]+)?/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:apache:tomcat',
    category: 'Application Server',
    description: 'Apache Tomcat Application Server',
    defaultPorts: [8080, 8443, 8009],
    knownCves: ['CVE-2023-46589', 'CVE-2022-23802', 'CVE-2020-1938'],
  },
  {
    service: 'http',
    product: 'Node.js',
    bannerRegex: /Node\.js[\/\s]*([\d.]+)/i,
    confidence: 0.85,
    cpeIdentifier: 'cpe:/a:nodejs:node.js',
    category: 'Runtime',
    description: 'Node.js Runtime (Express/HTTP module)',
    defaultPorts: [3000, 8000, 8888],
  },
  {
    service: 'http',
    product: 'Python',
    bannerRegex: /(Python[/\s]*[\d.]+.*?(?:SimpleHTTP|uvicorn|gunicorn|Django|Flask))/i,
    confidence: 0.85,
    cpeIdentifier: 'cpe:/a:python:python',
    category: 'Runtime',
    description: 'Python-based Web Server',
    defaultPorts: [8000, 5000, 8080],
  },
  {
    service: 'http',
    product: 'Go',
    bannerRegex: /Go-http-client|go\s*[\d.]+/i,
    confidence: 0.8,
    cpeIdentifier: 'cpe:/a:golang:go',
    category: 'Runtime',
    description: 'Go Language HTTP Server',
    defaultPorts: [8080, 9000],
  },

  // ========== SSH SERVERS ==========
  {
    service: 'ssh',
    product: 'OpenSSH',
    bannerRegex: /^SSH[-_.]?\d.*?OpenSSH[_-]?([\d.]+p?\d*)/i,
    confidence: 0.98,
    cpeIdentifier: 'cpe:/a:openbsd:openssh',
    category: 'Remote Access',
    description: 'OpenBSD OpenSSH Server',
    defaultPorts: [22],
    knownCves: ['CVE-2023-38408', 'CVE-2023-25194', 'CVE-2021-28041'],
  },
  {
    service: 'ssh',
    product: 'Dropbear',
    bannerRegex: /^SSH[-_.]?\d.*?dropbear[_-]?([\d.]+)?/i,
    confidence: 0.95,
    cpeIdentifier: 'cpe:/a:matt_johnston:dropbear_ssh_server',
    category: 'Remote Access',
    description: 'Dropbear SSH Server (Lightweight)',
    defaultPorts: [22],
  },
  {
    service: 'ssh',
    product: 'libssh',
    bannerRegex: /^SSH[-_.]?\d.*?libssh/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:libssh:libssh',
    category: 'Library',
    description: 'libssh-based SSH Implementation',
    defaultPorts: [22],
    knownCves: ['CVE-2023-6933', 'CVE-2018-10933'],
  },

  // ========== FTP SERVERS ==========
  {
    service: 'ftp',
    product: 'vsftpd',
    bannerRegex: /^220.*?vsftpd\s*([\d.]+)?/i,
    confidence: 0.95,
    cpeIdentifier: 'cpe:/a:beasts:vsftpd',
    category: 'File Transfer',
    description: 'Very Secure FTP Daemon',
    defaultPorts: [21],
    knownCves: ['CVE-2021-21741'],
  },
  {
    service: 'ftp',
    product: 'ProFTPD',
    bannerRegex: /^220.*?ProFTPD\s*([\d.]+)?/i,
    confidence: 0.95,
    cpeIdentifier: 'cpe:/a:proftpd:proftpd',
    category: 'File Transfer',
    description: 'Professional FTP Daemon',
    defaultPorts: [21],
    knownCves: ['CVE-2023-48632', 'CVE-2022-22754'],
  },
  {
    service: 'ftp',
    product: 'Pure-FTPd',
    bannerRegex: /^220.*?Pure-FTPd\s*([\d.]+)?/i,
    confidence: 0.93,
    cpeIdentifier: 'cpe:/a:pureftpd:pure-ftpd',
    category: 'File Transfer',
    description: 'Pure FTP Server',
    defaultPorts: [21],
  },
  {
    service: 'ftp',
    product: 'FileZilla Server',
    bannerRegex: /^220.*?FileZilla Server version ([\d.]+)/i,
    confidence: 0.92,
    cpeIdentifier: 'cpe:/a:filezilla_project:filezilla_server',
    category: 'File Transfer',
    description: 'FileZilla FTP Server',
    defaultPorts: [21],
  },
  {
    service: 'ftp',
    product: 'Microsoft ftpd',
    bannerRegex: /^220.*?Microsoft FTP Service/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:microsoft:ftp_service',
    category: 'File Transfer',
    description: 'Windows Built-in FTP Service',
    defaultPorts: [21],
  },

  // ========== MAIL SERVERS ==========
  {
    service: 'smtp',
    product: 'Postfix',
    bannerRegex: /^220.*?Postfix/i,
    confidence: 0.94,
    cpeIdentifier: 'cpe:/a:postfix:postfix',
    category: 'Mail Server',
    description: 'Postfix Mail Transfer Agent',
    defaultPorts: [25, 587, 465],
  },
  {
    service: 'smtp',
    product: 'Sendmail',
    bannerRegex: /^220.*?Sendmail/i,
    confidence: 0.93,
    cpeIdentifier: 'cpe:/a:sendmail:sendmail',
    category: 'Mail Server',
    description: 'Sendmail MTA',
    defaultPorts: [25, 587],
  },
  {
    service: 'smtp',
    product: 'Exim',
    bannerRegex: /^220.*?Exim\s*([\d.]+)?/i,
    confidence: 0.94,
    cpeIdentifier: 'cpe:/a:exim:exim-mta',
    category: 'Mail Server',
    description: 'Exim Mail Transfer Agent',
    defaultPorts: [25, 587, 465],
    knownCves: ['CVE-2023-42314', 'CVE-2023-42315', 'CVE-2020-28011'],
  },
  {
    service: 'smtp',
    product: 'Microsoft SMTP',
    bannerRegex: /^220.*?Microsoft ESMTP/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:microsoft:exchange_server',
    category: 'Mail Server',
    description: 'Microsoft Exchange/SMTP Service',
    defaultPorts: [25, 587],
  },
  {
    service: 'imap',
    product: 'Courier IMAP',
    bannerRegex: /^\*\s*OK.*?Courier-IMAP/i,
    confidence: 0.92,
    cpeIdentifier: 'cpe:/a:courier:courier_imap_server',
    category: 'Mail Server',
    description: 'Courier IMAP Server',
    defaultPorts: [143, 993],
  },
  {
    service: 'imap',
    product: 'Dovecot',
    bannerRegex: /^\*\s*OK.*?Dovecot/i,
    confidence: 0.94,
    cpeIdentifier: 'cpe:/a:dovecot:dovecot',
    category: 'Mail Server',
    description: 'Dovecot IMAP/POP3 Server',
    defaultPorts: [143, 993, 110, 995],
  },
  {
    service: 'pop3',
    product: 'Dovecot POP3',
    bannerRegex: /^\+OK.*?Dovecot/i,
    confidence: 0.93,
    cpeIdentifier: 'cpe:/a:dovecot:dovecot',
    category: 'Mail Server',
    description: 'Dovecot POP3 Server',
    defaultPorts: [110, 995],
  },

  // ========== DATABASES ==========
  {
    service: 'mysql',
    product: 'MySQL',
    bannerRegex: /[^\n]*\d+\.\d+\.\d+[^\n]*mysql/i,
    confidence: 0.92,
    cpeIdentifier: 'cpe:/a:mysql:mysql',
    category: 'Database',
    description: 'MySQL/MariaDB Database Server',
    defaultPorts: [3306],
    knownCves: ['CVE-2022-27456', 'CVE-2021-2470'],
  },
  {
    service: 'postgresql',
    product: 'PostgreSQL',
    bannerRegex: /(?:NBE|GAB) PostgreSQL server ([\d.]+)/i,
    confidence: 0.95,
    cpeIdentifier: 'cpe:/a:postgresql:postgresql',
    category: 'Database',
    description: 'PostgreSQL Database Server',
    defaultPorts: [5432],
    knownCves: ['CVE-2023-39417', 'CVE-2022-2655'],
  },
  {
    service: 'mssql',
    product: 'Microsoft SQL Server',
    bannerRegex: /Microsoft SQL Server|TDS protocol/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:microsoft:sql_server',
    category: 'Database',
    description: 'Microsoft SQL Server',
    defaultPorts: [1433],
    knownCves: ['CVE-2023-35369', 'CVE-2023-29296'],
  },
  {
    service: 'redis',
    product: 'Redis',
    bannerRegex: /^-NOAUTH Authentication required|^-\s*ERR operation not permitted/i,
    confidence: 0.88,
    cpeIdentifier: 'cpe:/a:redis:redis',
    category: 'Cache/Message Queue',
    description: 'Redis In-Memory Data Store',
    defaultPorts: [6379],
    knownCves: ['CVE-2023-28842', 'CVE-2022-0543'],
  },
  {
    service: 'mongodb',
    product: 'MongoDB',
    bannerRegex: /MongoDB/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:mongodb:mongodb',
    category: 'Database',
    description: 'MongoDB Document Database',
    defaultPorts: [27017],
    knownCves: ['CVE-2023-37447', 'CVE-2022-26277'],
  },
  {
    service: 'elasticsearch',
    product: 'Elasticsearch',
    bannerRegex: /"version"\s*:\s*"[\d.]+".*"name"\s*:\s*"[^"]+"/i,
    confidence: 0.92,
    cpeIdentifier: 'cpe:/a:elastic:elasticsearch',
    category: 'Search Engine',
    description: 'Elasticsearch Search Engine',
    defaultPorts: [9200, 9300],
  },
  {
    service: 'cassandra',
    product: 'Apache Cassandra',
    bannerRegex: /Cassandra/i,
    confidence: 0.88,
    cpeIdentifier: 'cpe:/a:apache:cassandra',
    category: 'Database',
    description: 'Apache Cassandra Distributed DB',
    defaultPorts: [9042],
  },

  // ========== LDAP/DIRECTORY ==========
  {
    service: 'ldap',
    product: 'OpenLDAP',
    bannerRegex: /OpenLDAP/i,
    confidence: 0.92,
    cpeIdentifier: 'cpe:/a:openldap:openldap',
    category: 'Directory Service',
    description: 'OpenLDAP Directory Server',
    defaultPorts: [389, 636],
  },
  {
    service: 'ldap',
    product: 'Microsoft Active Directory',
    bannerRegex: /Active Directory|Microsoft LDAP/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:microsoft:active_directory',
    category: 'Directory Service',
    description: 'Microsoft Active Directory Domain Controller',
    defaultPorts: [389, 636, 3268, 3269],
  },

  // ========== VNC/RDP ==========
  {
    service: 'vnc',
    product: 'VNC/TightVNC/TigerVNC',
    bannerRegex: /RFB \d{3}\.\d{3}/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:realvnc:vnc',
    category: 'Remote Desktop',
    description: 'VNC Remote Desktop Protocol',
    defaultPorts: [5900, 5901, 5902],
  },
  {
    service: 'rdp',
    product: 'Remote Desktop Protocol',
    bannerRegex: /\x03\x00\x00.*?\x0d\x12\x00\x00/i,
    confidence: 0.85,
    cpeIdentifier: 'cpe:/a:microsoft:remote_desktop_services',
    category: 'Remote Desktop',
    description: 'Microsoft RDP (Cerdent detected)',
    defaultPorts: [3389],
  },

  // ========== DNS ==========
  {
    service: 'dns',
    product: 'BIND',
    bannerRegex: /BIND\s*([\d.]+)?/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:isc:bind',
    category: 'DNS',
    description: 'ISC BIND DNS Server',
    defaultPorts: [53],
    knownCves: ['CVE-2023-28771', 'CVE-2023-33791'],
  },
  {
    service: 'dns',
    product: 'dnsmasq',
    bannerRegex: /dnsmasq/i,
    confidence: 0.88,
    cpeIdentifier: 'cpe:/a:thekelleys:dnsmasq',
    category: 'DNS/DHCP',
    description: 'DNSmasq DNS Forwarder',
    defaultPorts: [53],
  },

  // ========== SNMP ==========
  {
    service: 'snmp',
    product: 'Net-SNMP',
    bannerRegex: /net-snmp/i,
    confidence: 0.88,
    cpeIdentifier: 'cpe:/a:net-snmp:net-snmp',
    category: 'Network Management',
    description: 'Net-SNMP Agent',
    defaultPorts: [161],
  },

  // ========== MISCELLANEOUS ==========
  {
    service: 'telnet',
    product: 'Telnet',
    bannerRegex: /telnet|login:\s*$/i,
    confidence: 0.75,
    cpeIdentifier: 'cpe:/a:microsoft:telnet_service',
    category: 'Remote Access',
    description: 'Generic Telnet Service',
    defaultPorts: [23],
  },
  {
    service: 'rpcbind',
    product: 'RPC Bind',
    bannerRegex: /rpcbind|portmapper/i,
    confidence: 0.85,
    cpeIdentifier: 'cpe:/a:rpcbind_project:rpcbind',
    category: 'RPC',
    description: 'RPC Portmapper/Binder',
    defaultPorts: [111],
  },
  {
    service: 'rsync',
    product: 'Rsync',
    bannerRegex: /^@RSYNCD: [\d.]+/i,
    confidence: 0.92,
    cpeIdentifier: 'cpe:/a:samba:rsync',
    category: 'File Sync',
    description: 'Rsync File Synchronization',
    defaultPorts: [873],
  },
  {
    service: 'git',
    product: 'Git Daemon',
    bannerRegex: /^[0-9a-f]{40} HEAD/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:git-scm:git',
    category: 'Version Control',
    description: 'Git Version Control Daemon',
    defaultPorts: [9418],
  },
  {
    service: 'memcached',
    product: 'Memcached',
    bannerRegex: /STAT pid [\d]+/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:memcached:memcached',
    category: 'Cache',
    description: 'Memcached Distributed Cache',
    defaultPorts: [11211],
  },
  {
    service: 'rabbitmq',
    product: 'RabbitMQ',
    bannerRegex: /AMQP/i,
    confidence: 0.88,
    cpeIdentifier: 'cpe:/a:pivotal_software:rabbitmq',
    category: 'Message Queue',
    description: 'RabbitMQ Message Broker',
    defaultPorts: [5672, 15672, 25672],
  },
  {
    service: 'zookeeper',
    product: 'Apache ZooKeeper',
    bannerRegex: /zookeeper/i,
    confidence: 0.87,
    cpeIdentifier: 'cpe:/a:apache:zookeeper',
    category: 'Coordination',
    description: 'Apache ZooKeeper Coordination Service',
    defaultPorts: [2181],
  },
  {
    service: 'kubernetes-api',
    product: 'Kubernetes API Server',
    bannerRegex: /kubernetes/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:kubernetes:kubernetes',
    category: 'Container Orchestration',
    description: 'Kubernetes API Server',
    defaultPorts: [6443, 443, 8080],
  },
  {
    service: 'docker',
    product: 'Docker',
    bannerRegex: /docker/i,
    confidence: 0.9,
    cpeIdentifier: 'cpe:/a:docker:docker',
    category: 'Container Runtime',
    description: 'Docker Registry/API',
    defaultPorts: [2375, 2376, 5000],
  },
];

// Compile all signatures into usable format
const COMPILED_SIGNATURES: ServiceSignature[] = SERVICE_SIGNATURES.map((sig, index) => ({
  ...sig,
  id: `sig-${index}`,
}));

// ============================================================================
// SERVICE FINGERPRINTER CLASS
// ============================================================================

export class NativeServiceFingerprinter extends EventEmitter {
  private config: Required<FingerprintConfig>;
  private isRunning: boolean = false;

  constructor(config: FingerprintConfig = {}) {
    super();
    this.config = {
      timeout: config.timeout ?? 10000,
      analyzeTls: config.analyzeTls ?? true,
      maxBannerLength: config.maxBannerLength ?? 16384,
      aggressiveDetection: config.aggressiveDetection ?? true,
    };
  }

  /**
   * Grab banner from a TCP socket
   */
  private async grabBanner(
    ip: string,
    port: number,
    useTls: boolean = false
  ): Promise<{ banner: string; socket: Socket | TlsSocket }> {
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        try { socket.destroy(); } catch {}
        reject(new Error(`Banner grab timed out after ${this.config.timeout}ms`));
      }, this.config.timeout);

      let socket: Socket | TlsSocket;

      if (useTls) {
        socket = tlsConnect(
          { host: ip, port, rejectUnauthorized: false },
          () => {
            clearTimeout(timeout);
            resolve({ banner: '', socket });
          }
        );
      } else {
        socket = createConnection({ host: ip, port }, () => {
          // Wait briefly for banner data
        });
      }

      let bannerData = Buffer.alloc(0);
      
      socket.on('data', (data: Buffer) => {
        bannerData = Buffer.concat([bannerData, data]);
        
        if (bannerData.length >= this.config.maxBannerLength) {
          clearTimeout(timeout);
          resolve({ 
            banner: bannerData.toString('utf-8').substring(0, this.config.maxBannerLength), 
            socket 
          });
        }
      });

      // Set a secondary timeout for waiting on more data
      setTimeout(() => {
        if (bannerData.length > 0) {
          clearTimeout(timeout);
          resolve({
            banner: bannerData.toString('utf-8'),
            socket,
          });
        }
      }, this.config.timeout / 2);

      socket.on('error', (err: Error) => {
        clearTimeout(timeout);
        reject(err);
      });

      socket.setTimeout(this.config.timeout);
      socket.on('timeout', () => {
        clearTimeout(timeout);
        if (bannerData.length > 0) {
          resolve({ banner: bannerData.toString('utf-8'), socket });
        } else {
          reject(new Error('Timeout waiting for banner'));
        }
      });
    });
  }

  /**
   * Send probe and get response
   */
  private async sendProbe(socket: Socket | TlsSocket, probe: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        resolve('');
      }, 5000);

      let responseData = Buffer.alloc(0);

      socket.once('data', (data: Buffer) => {
        responseData = data;
        clearTimeout(timeout);
        resolve(data.toString('utf-8'));
      });

      socket.write(probe, (err) => {
        if (err) {
          clearTimeout(timeout);
          reject(err);
        }
      });
    });
  }

  /**
   * Analyze TLS connection details
   */
  private async analyzeTls(socket: TlsSocket): Promise<TlsInfo> {
    const cert = socket.getPeerCertificate(false);
    
    const certInfo: CertificateInfo = {
      subject: cert.subject?.CN || cert.subject?.O || 'Unknown',
      issuer: cert.issuer?.CN || cert.issuer?.O || 'Unknown',
      serialNumber: cert.serialNumber || 'Unknown',
      validFrom: new Date(cert.valid_from || 0),
      validTo: new Date(cert.valid_to || 0),
      fingerprints: {
        sha256: cert.fingerprint256 || 'Unknown',
        sha1: cert.fingerprint || 'Unknown',
      },
      isExpired: new Date() > new Date(cert.valid_to || 0),
      isSelfSigned: cert.issuer?.CN === cert.subject?.CN,
      altNames: cert.subjectaltname?.split(',').map(s => s.trim()) || [],
    };

    const tlsVersion = socket.getProtocol() || 'Unknown';
    const cipher = socket.getCipher()?.name || 'Unknown';

    // Check for TLS vulnerabilities
    const vulns: string[] = [];
    if (tlsVersion.includes('SSLv3')) vulns.push('POODLE (SSLv3)');
    if (tlsVersion.includes('TLSv1') && !tlsVersion.includes('.')) vulns.push('BEAST (TLS 1.0)');
    if (cipher.startsWith('RC4')) vulns.push('RC4 Weak Cipher');
    if (cipher.startsWith('DES') || cipher.startsWith('3DES')) vulns.push('DES/3DES Weak Cipher');
    if (certInfo.isSelfSigned) vulns.push('Self-Signed Certificate');
    if (certInfo.isExpired) vulns.push('Expired Certificate');

    return {
      version: tlsVersion,
      cipher,
      protocol: tlsVersion,
      certificate: certInfo,
      vulnerabilities: vulns,
    };
  }

  /**
   * Match banner against signature database
   */
  private matchSignatures(banner: string, port: number): ServiceSignature[] {
    const matches: ServiceSignature[] = [];

    for (const sig of COMPILED_SIGNATURES) {
      // Check if port is in default ports for this service (boost confidence)
      const portMatch = !sig.defaultPorts || sig.defaultPorts.includes(port);
      
      try {
        if (sig.bannerRegex.test(banner)) {
          // Adjust confidence based on port match
          const adjustedSig = {
            ...sig,
            confidence: portMatch ? sig.confidence : sig.confidence * 0.8,
          };
          matches.push(adjustedSig);
        }
      } catch {
        // Invalid regex - skip
      }
    }

    // Sort by confidence descending
    return matches.sort((a, b) => b.confidence - a.confidence);
  }

  /**
   * Extract version from banner using matched pattern
   */
  private extractVersion(banner: string, signature: ServiceSignature): string {
    const match = banner.match(signature.bannerRegex);
    if (match && match[1]) {
      return match[1].trim();
    }
    return 'Unknown';
  }

  /**
   * Generate CPE string
   */
  private generateCpe(signature: ServiceSignature, version: string): string {
    if (!signature.cpeIdentifier) return '';
    
    if (version && version !== 'Unknown') {
      return `${signature.cpeIdentifier}:${version}`;
    }
    return signature.cpeIdentifier;
  }

  /**
   * Guess OS based on service fingerprints
   */
  private guessOs(fingerprints: FingerprintResult[]): string | undefined {
    const indicators: Record<string, number> = {};

    for (const fp of fingerprints) {
      // Windows indicators
      if (fp.product.includes('Microsoft') || fp.product.includes('IIS')) {
        indicators['Windows'] = (indicators['Windows'] || 0) + 2;
      }
      if (fp.service === 'rdp' || fp.service === 'mssql') {
        indicators['Windows'] = (indicators['Windows'] || 0) + 2;
      }
      
      // Linux indicators
      if (fp.product.includes('OpenSSH') || fp.product.includes('Apache')) {
        indicators['Linux'] = (indicators['Linux'] || 0) + 1;
      }
      if (fp.product.includes('nginx') || fp.product.includes('vsftpd')) {
        indicators['Linux'] = (indicators['Linux'] || 0) + 1;
      }
      if (fp.product.includes('PostgreSQL') || fp.product.includes('Redis')) {
        indicators['Linux'] = (indicators['Linux'] || 0) + 1;
      }

      // Network device indicators
      if (fp.service === 'snmp' || fp.banner.toLowerCase().includes('cisco')) {
        indicators['Network Device'] = (indicators['Network Device'] || 0) + 2;
      }
    }

    // Return highest scoring OS guess
    const sorted = Object.entries(indicators).sort(([, a], [, b]) => b - a);
    return sorted.length > 0 && sorted[0][1] >= 2 ? sorted[0][0] : undefined;
  }

  /**
   * Fingerprint a single port
   */
  public async fingerprintPort(
    target: string,
    ip: string,
    port: number,
    protocol: 'tcp' | 'udp' = 'tcp'
  ): Promise<FingerprintResult | null> {
    this.emit('fingerprint-start', { target, ip, port, protocol });

    try {
      // Determine if we should try TLS first
      const tlsPorts = [443, 8443, 9443, 465, 993, 995, 636];
      const shouldTryTls = this.config.analyzeTls && tlsPorts.includes(port);

      // Grab banner
      const { banner: rawBanner, socket } = await this.grabBanner(ip, port, shouldTryTls);

      // If no banner received, try sending probes
      let finalBanner = rawBanner;
      
      if (!finalBanner || finalBanner.length < 10) {
        // Try common probes based on port
        const probes = this.getProbeForPort(port);
        for (const probe of probes) {
          try {
            const response = await this.sendProbe(socket, probe);
            if (response) {
              finalBanner = finalBanner ? `${finalBanner}\n${response}` : response;
              break;
            }
          } catch {
            continue;
          }
        }
      }

      // Clean up socket
      try { socket.destroy(); } catch {}

      if (!finalBanner) {
        this.emit('no-banner', { target, ip, port });
        return null;
      }

      // Match signatures
      const matches = this.matchSignatures(finalBanner, port);
      
      if (matches.length === 0) {
        this.emit('no-match', { target, ip, port, banner: finalBanner });
        return null;
      }

      // Use best match
      const bestMatch = matches[0];
      const version = this.extractVersion(finalBanner, bestMatch);
      const cpe = this.generateCpe(bestMatch, version);

      // Get TLS info if applicable
      let tlsInfo: TlsInfo | undefined;
      if (shouldTryTls && socket instanceof TlsSocket) {
        tlsInfo = await this.analyzeTls(socket);
      }

      const result: FingerprintResult = {
        target,
        ip,
        port,
        protocol,
        rawBanner: finalBanner,
        service: bestMatch.service,
        product: bestMatch.product || bestMatch.service,
        version,
        confidence: bestMatch.confidence,
        cpe,
        description: bestMatch.description,
        knownVulnerabilities: bestMatch.knownCves || [],
        tlsInfo,
        timestamp: new Date(),
      };

      this.emit('fingerprint-complete', result);
      return result;

    } catch (error) {
      this.emit('fingerprint-error', { target, ip, port, error });
      return null;
    }
  }

  /**
   * Get appropriate probes for a given port
   */
  private getProbeForPort(port: number): string[] {
    const probesByPort: Record<number, string[]> = {
      80: ['GET / HTTP/1.1\r\nHost: target\r\n\r\n', 'HEAD / HTTP/1.0\r\n\r\n'],
      443: ['GET / HTTP/1.1\r\nHost: target\r\n\r\n'],
      21: ['USER test\r\n'],
      22: ['\r\n'], // SSH sends banner automatically
      25: ['EHLO test\r\n'],
      110: ['USER test\r\n'],
      143: ['A001 CAPABILITY\r\n'],
      3306: ['\n'], // MySQL sends greeting
      5432: ['\r\n'], // PostgreSQL sends error
      6379: ['INFO\r\n', 'PING\r\n'],
      27017: ['\r\n'], // MongoDB sends info
      9200: ['GET / HTTP/1.1\r\nHost: target\r\n\r\n'],
      11211: ['version\r\n', 'stats\r\n'],
      5900: ['\x03\x00'], // RFB protocol
      3389: ['\x03\x00\x00'], // RDP negotiation
      23: ['\r\n'],
      111: ['\r\n'],
    };

    return probesByPort[port] || ['\r\n', '\n'];
  }

  /**
   * Fingerprint multiple ports on a target
   */
  public async fingerprintTarget(
    target: string,
    ip: string,
    openPorts: Array<{ port: number; protocol: 'tcp' | 'udp' }>
  ): Promise<FingerprintResult[]> {
    this.isRunning = true;
    const results: FingerprintResult[] = [];
    const total = openPorts.length;

    this.emit('target-start', { target, ip, totalPorts: total });

    for (let i = 0; i < openPorts.length; i++) {
      if (!this.isRunning) break;

      const { port, protocol } = openPorts[i];
      const result = await this.fingerprintPort(target, ip, port, protocol);
      
      if (result) {
        results.push(result);
      }

      this.emit('progress', {
        current: i + 1,
        total,
        percentage: Math.round(((i + 1) / total) * 100),
      });
    }

    // Attempt OS guessing
    const osGuess = this.guessOs(results);
    if (osGuess) {
      this.emit('os-guess', { target, os: osGuess });
    }

    this.emit('target-complete', { target, resultsCount: results.length });
    this.isRunning = false;
    return results;
  }

  /**
   * Cancel ongoing fingerprinting
   */
  public cancel(): void {
    this.isRunning = false;
    this.emit('cancelled');
  }

  /**
   * Get all available signatures
   */
  public static getSignatures(): ServiceSignature[] {
    return [...COMPILED_SIGNATURES];
  }

  /**
   * Get signatures by service name
   */
  public static getSignaturesByService(service: string): ServiceSignature[] {
    return COMPILED_SIGNATURES.filter(s => s.service === service);
  }

  /**
   * Get signatures by category
   */
  public static getSignaturesByCategory(category: string): ServiceSignature[] {
    return COMPILED_SIGNATURES.filter(s => s.category === category);
  }
}

// ============================================================================
// EXPORTS
// ============================================================================

export default NativeServiceFingerprinter;

// ============================================================================
// HTTP SERVER - Microservice Endpoint
// ============================================================================

const SERVER_PORT = parseInt(process.env.PORT || '3009', 10);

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
        service: 'service-fingerprinter',
        version: '1.0.0',
        timestamp: new Date().toISOString(),
        endpoints: ['/health', '/api/execute'],
      }, { headers: corsHeaders });
    }
    
    // Execute endpoint
    if (url.pathname === '/api/execute' && req.method === 'POST') {
      try {
        const body = await req.json();
        const { target, ip, port, ports, timeout } = body;
        
        if (!target || !ip) {
          return Response.json({ 
            success: false, 
            error: 'Missing required parameters: target and ip' 
          }, { status: 400, headers: corsHeaders });
        }
        
        const fingerprinter = new NativeServiceFingerprinter({ timeout });
        
        let result;
        
        if (port) {
          // Fingerprint single port
          result = await fingerprinter.fingerprintPort(target, ip, port);
        } else if (ports && Array.isArray(ports)) {
          // Fingerprint multiple ports
          const openPorts = ports.map((p: number) => ({ 
            port: p, 
            protocol: 'tcp' as const 
          }));
          
          // Set a timeout for fingerprinting (5 minutes max)
          const fingerprintPromise = fingerprinter.fingerprintTarget(target, ip, openPorts);
          const timeoutPromise = new Promise((_, reject) => 
            setTimeout(() => reject(new Error('Fingerprinting timeout exceeded (5 minutes)')), 300000)
          );
          
          result = await Promise.race([fingerprintPromise, timeoutPromise]);
        } else {
          return Response.json({ 
            success: false, 
            error: 'Missing required parameter: port or ports array' 
          }, { status: 400, headers: corsHeaders });
        }
        
        return Response.json({
          success: true,
          data: result,
        }, { headers: corsHeaders });
      } catch (error) {
        return Response.json({ 
          success: false, 
          error: error instanceof Error ? error.message : String(error) 
        }, { status: 500, headers: corsHeaders });
      }
    }
    
    return Response.json({ error: 'Not Found' }, { status: 404, headers: corsHeaders });
  },
});

console.log(`[service-fingerprinter] Service running on port ${SERVER_PORT}`);
export { server };
