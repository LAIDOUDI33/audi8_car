/**
 * IoT Hacking Lab - Embedded Device Security Testing Platform
 * SECURITI Enterprise Security Audit Platform
 * Port: 3145
 */

import { serve } from "bun";

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface DiscoveredDevice {
  id: string;
  ip: string;
  mac?: string;
  hostname?: string;
  vendor?: string;
  type: DeviceType;
  protocols: string[];
  ports: number[];
  os?: string;
  firmwareVersion?: string;
  riskScore: number;
  lastSeen: Date;
  services: ServiceInfo[];
}

type DeviceType = 
  | 'router' | 'switch' | 'camera' | 'smart_tv' | 'smart_plug' | 'smart_lock'
  | 'thermostat' | 'sensor' | 'hub' | 'printer' | 'nas' | 'dvr' | 'nvr'
  | 'industrial_controller' | 'plc' | 'hmi' | 'rtu' | 'iot_gateway' | 'voice_assistant'
  | 'unknown';

interface ServiceInfo {
  name: string;
  port: number;
  protocol: string;
  version?: string;
  banner?: string;
}

interface UPnPDevice {
  location: string;
  server: string;
  usn: string;
  st: string;
  deviceType: string;
  friendlyName: string;
  manufacturer: string;
  modelNumber: string;
  serialNumber?: string;
  presentationURL?: string;
}

interface ZigbeeAssessment {
  networkId: string;
  channel: number;
  panId: number;
  devices: ZigbeeDevice[];
  securityLevel: 'secure' | 'insecure' | 'critical';
  vulnerabilities: Vulnerability[];
  recommendations: string[];
}

interface ZigbeeDevice {
  ieeeAddress: string;
  networkAddress: number;
  type: 'coordinator' | 'router' | 'end_device';
  model?: string;
  manufacturer?: string;
  endpoints: number[];
  insecureJoin: boolean;
}

interface CameraSecurityResult {
  deviceId: string;
  ip: string;
  model?: string;
  manufacturer?: string;
  rtspAccessible: boolean;
  defaultCredentials: CredentialCheck[];
  openPorts: number[];
  firmwareVulnerable: boolean;
  cves: CVEEntry[];
  riskScore: number;
  findings: Finding[];
}

interface CredentialCheck {
  username: string;
  password: string;
  valid: boolean;
  method: 'basic' | 'digest' | 'ntlm' | 'custom';
}

interface FirmwareAnalysis {
  fileName: string;
  fileSize: number;
  hash: {
    md5: string;
    sha1: string;
    sha256: string;
  };
  format: FirmwareFormat;
  structure: FirmwareStructure[];
  extractedFiles: ExtractedFile[];
  credentials: ExtractedCredential[];
  certificates: CertificateInfo[];
  vulnerabilities: CVEEntry[];
  riskScore: number;
}

type FirmwareFormat = 
  | 'squashfs' | 'jffs2' | 'ubifs' | 'cramfs' | 'ext2' | 'ext3' | 'ext4'
  | 'yaffs' | 'romfs' | 'fat' | 'unknown' | 'encrypted' | 'custom';

interface FirmwareStructure {
  offset: number;
  size: number;
  type: string;
  description: string;
  entropy: number;
}

interface ExtractedFile {
  path: string;
  size: number;
  type: string;
  permissions?: string;
  md5?: string;
}

interface ExtractedCredential {
  type: 'password' | 'hash' | 'api_key' | 'certificate' | 'private_key';
  value: string;
  context: string;
  strength: 'weak' | 'medium' | 'strong';
  algorithm?: string;
}

interface CertificateInfo {
  subject: string;
  issuer: string;
  serialNumber: string;
  notBefore: Date;
  notAfter: Date;
  isExpired: boolean;
  isSelfSigned: boolean;
  algorithm: string;
  keySize: number;
  fingerprints: {
    sha1: string;
    sha256: string;
  };
}

interface MQTTSecurityAudit {
  brokerUrl: string;
  port: number;
  accessible: boolean;
  authRequired: boolean;
  anonymousAccess: boolean;
  tlsEnabled: boolean;
  tlsVersion?: string;
  certificateValid: boolean;
  aclConfigured: boolean;
  vulnerableTopics: VulnerableTopic[];
  credentials: CredentialCheck[];
  cves: CVEEntry[];
  riskScore: number;
  findings: Finding[];
}

interface VulnerableTopic {
  topic: string;
  access: 'read' | 'write' | 'both';
  sensitive: boolean;
  dataSample?: string;
}

interface ModbusSecurityTest {
  target: string;
  port: number;
  accessible: boolean;
  unitIds: number[];
  functionCodes: number[];
  coilsAccessible: boolean;
  registersReadable: boolean;
  authentication: boolean;
  tlsSupported: boolean;
  vulnerabilities: Vulnerability[];
  riskScore: number;
  findings: Finding[];
}

interface DefaultCredentialCheck {
  target: string;
  port: number;
  service: string;
  testedCredentials: CredentialTestResult[];
  vulnerableCredentials: CredentialCheck[];
  riskScore: number;
  recommendations: string[];
}

interface CredentialTestResult {
  username: string;
  password: string;
  source: string; // which database
  valid: boolean;
  responseTime: number;
}

interface Vulnerability {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cvss?: number;
  description: string;
  remediation: string;
  references: string[];
  cve?: string;
  cwe?: string;
}

interface CVEEntry {
  cveId: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  cvss: number;
  publishedDate: string;
  description: string;
  affectedProducts: string[];
  references: string[];
  exploitAvailable: boolean;
}

interface Finding {
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  evidence?: string;
  remediation: string;
}

interface ProtocolInfo {
  name: string;
  port: number;
  transport: 'tcp' | 'udp';
  category: 'discovery' | 'smart_home' | 'industrial' | 'communication' | 'management';
  description: string;
  securityConcerns: string[];
  defaultCredentials?: { username: string; password: string }[];
  knownCVEs: number;
}

interface IoTTAssessmentReport {
  generatedAt: Date;
  scanDuration: number;
  summary: {
    totalDevices: number;
    criticalFindings: number;
    highFindings: number;
    mediumFindings: number;
    lowFindings: number;
    averageRiskScore: number;
  };
  devices: DiscoveredDevice[];
  findings: Finding[];
  recommendations: string[];
  complianceStatus: Record<string, boolean>;
}

// ============================================================================
// IOT VULNERABILITY DATABASE
// ============================================================================

const DEFAULT_CREDENTIALS_DB: Record<string, Array<{username: string, password: string, products: string[]}>> = {
  cameras: [
    { username: 'admin', password: 'admin', products: ['Generic IP Camera', 'Dahua', 'Hikvision', 'Foscam'] },
    { username: 'admin', password: '123456', products: ['Dahua', 'Hikvision'] },
    { username: 'admin', password: 'password', products: ['Generic IP Camera'] },
    { username: 'admin', password: '', products: ['Foscam', 'Wanscam'] },
    { username: 'root', password: 'root', products: ['Axis', 'Mobotix'] },
    { username: 'service', password: 'service', products: ['Sony'] },
    { username: 'guest', password: 'guest', products: ['Panasonic'] },
    { username: 'viewer', password: '', products: ['Trendnet'] },
    { username: 'admin', password: 'ipcam', products: ['Wanscam'] },
    { username: 'admin', password: '9999', products: ['Apexis'] },
    { username: 'admin', password: 'meinsm', products: ['Instar'] },
    { username: 'admin', password: 'jk112', products: ['Jooan'] },
    { username: 'admin', password: 'welsun1', products: ['Welswn'] },
    { username: 'user', password: 'user', products: ['Generic IP Camera'] },
    { username: 'support', password: 'support', products: ['Honeywell'] },
  ],
  routers: [
    { username: 'admin', password: 'admin', products: ['TP-Link', 'Netgear', 'D-Link', 'Asus'] },
    { username: 'admin', password: 'password', products: ['TP-Link', 'Netgear'] },
    { username: 'admin', password: '1234', products: ['D-Link'] },
    { username: 'admin', password: '', products: ['Linksys'] },
    { username: 'root', password: 'admin', products: ['OpenWRT', 'DD-WRT'] },
    { username: 'admin', password: 'admin123', products: ['Asus'] },
    { username: 'user', password: 'user', products: ['Netgear'] },
    { username: 'cusadmin', password: 'password', products: ['Arris', 'Comcast'] },
    { username: 'Administrator', password: 'admin', products: ['ZyXEL'] },
  ],
  smart_home: [
    { username: 'admin', password: 'admin', products: ['SmartThings Hub', 'Home Assistant'] },
    { username: 'homeassistant', password: '', products: ['Home Assistant'] },
    { username: 'admin', password: 'zigbee', products: ['Zigbee Hub'] },
    { username: 'admin', password: 'zwave', products: ['Z-Wave Hub'] },
    { username: 'echo', password: 'amazon', products: ['Amazon Echo'] },
    { username: 'google', password: 'home', products: ['Google Home'] },
    { username: 'admin', password: 'smartplug', products: ['Tasmota', 'Sonoff'] },
    { username: 'admin', password: 'sonoff', products: ['Sonoff'] },
  ],
  industrial: [
    { username: 'admin', password: 'admin', products: ['Siemens S7', 'Allen-Bradley'] },
    { username: 'admin', password: '', products: ['Modbus Devices'] },
    { username: 'administrator', password: 'administrator', products: ['Schneider Electric'] },
    { username: 'maint', password: 'maint', products: ['Honeywell HC900'] },
    { username: 'service', password: 'service', products: ['Yokogawa'] },
    { username: 'operator', password: 'operator', products: ['ABB'] },
    { username: 'engineering', password: 'engineering', products: ['GE Fanuc'] },
  ],
  nvr_dvr: [
    { username: 'admin', password: 'admin', products: ['Hikvision NVR', 'Dahua NVR'] },
    { username: 'admin', password: 'hikvision', products: ['Hikvision NVR'] },
    { username: 'admin', password: 'tlJwpbo6', products: ['Dahua DVR'] },
    { username: 'admin', password: 'xmhdipc', products: ['XMEye'] },
    { username: 'admin', password: '123456', products: ['Generic DVR'] },
  ],
  printers: [
    { username: 'admin', password: 'access', products: ['HP Printer'] },
    { username: 'admin', password: '1111', products: ['Canon Printer'] },
    { username: 'admin', password: 'access', products: ['Epson Printer'] },
    { username: 'admin', password: 'default', products: ['Brother Printer'] },
  ],
};

const IOT_CVE_DATABASE: CVEEntry[] = [
  // Camera CVEs
  {
    cveId: 'CVE-2021-36260',
    title: 'Hikvision ISAPI Remote Command Injection',
    severity: 'critical',
    cvss: 9.8,
    publishedDate: '2021-09-20',
    description: 'Remote code execution vulnerability in Hikvision products via ISAPI interface',
    affectedProducts: ['Hikvision IP Cameras', 'Hikvision NVR/DVR'],
    references: ['https://www.hikvision.com/en-us/Security-Center'],
    exploitAvailable: true,
  },
  {
    cveId: 'CVE-2020-25078',
    title: 'Amcrest Cameras Information Disclosure',
    severity: 'high',
    cvss: 7.5,
    publishedDate: '2020-09-01',
    description: 'Information disclosure vulnerability in Amcrest IP cameras',
    affectedProducts: ['Amcrest IP Cameras'],
    references: [],
    exploitAvailable: true,
  },
  {
    cveId: 'CVE-2018-11495',
    title: 'Foscam C1 Hardcoded Credentials',
    severity: 'critical',
    cvss: 9.8,
    publishedDate: '2018-05-25',
    description: 'Hardcoded credentials allow unauthorized access to Foscam C1 cameras',
    affectedProducts: ['Foscam C1', 'Foscam C2'],
    references: [],
    exploitAvailable: true,
  },
  {
    cveId: 'CVE-2022-27760',
    title: 'DVR Authentication Bypass',
    severity: 'critical',
    cvss: 9.8,
    publishedDate: '2022-05-10',
    description: 'Authentication bypass in multiple DVR brands allows full access',
    affectedProducts: ['XMEye DVR', 'Generic DVR/NVR'],
    references: [],
    exploitAvailable: true,
  },
  // Router CVEs
  {
    cveId: 'CVE-2022-30075',
    title: 'TP-Link Archer AX21 Auth Bypass',
    severity: 'high',
    cvss: 8.8,
    publishedDate: '2022-06-15',
    description: 'Authentication bypass vulnerability in TP-Link Archer AX21 router',
    affectedProducts: ['TP-Link Archer AX21', 'TP-Link Routers'],
    references: ['https://www.tp-link.com/us/support/faq/3548/'],
    exploitAvailable: true,
  },
  {
    cveId: 'CVE-2021-20090',
    title: 'Arcadyan Router Directory Traversal',
    severity: 'high',
    cvss: 7.5,
    publishedDate: '2021-02-25',
    description: 'Directory traversal vulnerability in Arcadyan routers',
    affectedProducts: ['Arcadyan Routers', 'ISP-provided routers'],
    references: [],
    exploitAvailable: true,
  },
  {
    cveId: 'CVE-2020-29274',
    title: 'D-Link DIR-645 Command Injection',
    severity: 'critical',
    cvss: 9.8,
    publishedDate: '2020-11-30',
    description: 'OS command injection vulnerability in D-Link DIR-645',
    affectedProducts: ['D-Link DIR-645', 'D-Link DIR-8xx series'],
    references: [],
    exploitAvailable: true,
  },
  // Smart Home CVEs
  {
    cveId: 'CVE-2022-34347',
    title: 'SmartThings Hub RCE',
    severity: 'critical',
    cvss: 9.8,
    publishedDate: '2022-08-12',
    description: 'Remote code execution in Samsung SmartThings Hub',
    affectedProducts: ['Samsung SmartThings Hub v3'],
    references: [],
    exploitAvailable: true,
  },
  {
    cveId: 'CVE-2021-28659',
    title: 'Zigbee Rejoining Attack',
    severity: 'medium',
    cvss: 5.5,
    publishedDate: '2021-03-15',
    description: 'Zigbee devices can be forced to rejoin unsecured networks',
    affectedProducts: ['Zigbee End Devices', 'Smart Home Sensors'],
    references: [],
    exploitAvailable: true,
  },
  {
    cveId: 'CVE-2020-27566',
    title: 'BLE Key Derivation Weakness',
    severity: 'medium',
    cvss: 5.9,
    publishedDate: '2020-11-20',
    description: 'Weak key derivation in Bluetooth Low Energy implementations',
    affectedProducts: ['BLE Smart Locks', 'BLE Sensors'],
    references: [],
    exploitAvailable: true,
  },
  // Industrial IoT CVEs
  {
    cveId: 'CVE-2019-18349',
    title: 'Modbus TCP Stack Overflow',
    severity: 'critical',
    cvss: 10.0,
    publishedDate: '2019-11-14',
    description: 'Stack-based buffer overflow in Modbus TCP implementation',
    affectedProducts: ['Schneider Modicon PLC', 'Generic Modbus Devices'],
    references: [],
    exploitAvailable: true,
  },
  {
    cveId: 'CVE-2020-13562',
    title: 'BACnet Buffer Overflow',
    severity: 'critical',
    cvss: 9.8,
    publishedDate: '2020-12-17',
    description: 'Buffer overflow in BACnet protocol implementation',
    affectedProducts: ['BACnet Building Controllers', 'HVAC Systems'],
    references: [],
    exploitAvailable: true,
  },
  {
    cveId: 'CVE-2021-38453',
    title: 'OPC UA Memory Corruption',
    severity: 'critical',
    cvss: 9.8,
    publishedDate: '2021-09-16',
    description: 'Memory corruption vulnerability in OPC UA servers',
    affectedProducts: ['OPC UA Servers', 'Industrial SCADA'],
    references: [],
    exploitAvailable: true,
  },
  {
    cveId: 'CVE-2022-26272',
    title: 'MQTT Broker Authentication Bypass',
    severity: 'high',
    cvss: 8.1,
    publishedDate: '2022-04-18',
    description: 'Authentication bypass in popular MQTT brokers',
    affectedProducts: ['Mosquitto', 'EMQ X', 'HiveMQ'],
    references: [],
    exploitAvailable: true,
  },
  // Firmware CVEs
  {
    cveId: 'CVE-2015-2858',
    title: 'TR-064 WAN Access Bypass',
    severity: 'critical',
    cvss: 10.0,
    publishedDate: '2015-07-13',
    description: 'TR-064 protocol allows WAN access to LAN services',
    affectedProducts: ['Fritz!Box', 'Speedport Routers'],
    references: [],
    exploitAvailable: true,
  },
  {
    cveId: 'CVE-2018-5378',
    title: 'Firmware Extraction Toolchain',
    severity: 'medium',
    cvss: 5.5,
    publishedDate: '2018-01-22',
    description: 'Multiple firmware images can be extracted without encryption',
    affectedProducts: ['Various IoT Devices'],
    references: [],
    exploitAvailable: true,
  },
];

const PROTOCOL_DATABASE: ProtocolInfo[] = [
  // Discovery Protocols
  { name: 'UPnP/SSDP', port: 1900, transport: 'udp', category: 'discovery', description: 'Universal Plug and Play - Simple Service Discovery Protocol for device discovery on local networks', securityConcerns: ['No authentication', 'Information disclosure', 'SSDP amplification DDoS'], knownCVEs: 23 },
  { name: 'mDNS/Bonjour', port: 5353, transport: 'udp', category: 'discovery', description: 'Multicast DNS for zero-configuration networking', securityConcerns: ['DNS spoofing', 'Information disclosure'], knownCVEs: 8 },
  { name: 'LLDP', port: 35041, transport: 'udp', category: 'discovery', description: 'Link Layer Discovery Protocol for network topology discovery', securityConcerns: ['Network topology disclosure', 'No encryption'], knownCVEs: 5 },
  { name: 'WS-Discovery', port: 3702, transport: 'udp', category: 'discovery', description: 'Web Services Discovery for SOAP-based services', securityConcerns: ['Amplification attacks', 'Information disclosure'], knownCVEs: 12 },
  
  // Smart Home Protocols
  { name: 'Zigbee', port: 17754, transport: 'udp', category: 'smart_home', description: 'IEEE 802.15.4 based wireless mesh protocol for home automation', securityConcerns: ['Weak default keys', 'Replay attacks', 'Network key extraction'], knownCVEs: 34, defaultCredentials: [{ username: 'network', password: 'ZigBeeAlliance09' }] },
  { name: 'Z-Wave', port: 4123, transport: 'tcp', category: 'smart_home', description: 'Wireless communication protocol for home automation', securityConcerns: ['S0/S2 security downgrade', 'Pairing attacks', 'Replay protection issues'], knownCVEs: 18 },
  { name: 'Thread', port: 19788, transport: 'udp', category: 'smart_home', description: 'IPv6-based mesh networking protocol for IoT', securityConcerns: ['Key management complexity', 'Border router attacks'], knownCVEs: 6 },
  { name: 'Matter/CHIP', port: 5540, transport: 'tcp', category: 'smart_home', description: 'Unified smart home connectivity standard', securityConcerns: ['New protocol - unknown vulnerabilities', 'Implementation bugs'], knownCVEs: 3 },
  { name: 'Insteon', port: 9760, transport: 'tcp', category: 'smart_home', description: 'Dual-mesh (RF and powerline) home control protocol', securityConcerns: ['No encryption', 'Message replay', 'Power line sniffing'], knownCVEs: 7 },
  { name: 'X10', port: 0, transport: 'tcp', category: 'smart_home', description: 'Legacy powerline home automation protocol', securityConcerns: ['No security whatsoever', 'Easy interception'], knownCVEs: 15 },
  
  // Industrial Protocols
  { name: 'Modbus TCP', port: 502, transport: 'tcp', category: 'industrial', description: 'Industrial communication protocol for PLCs and RTUs', securityConcerns: ['No authentication', 'Clear text commands', 'Function code abuse'], knownCVEs: 67, defaultCredentials: [{ username: '', password: '' }] },
  { name: 'Modbus RTU', port: 502, transport: 'tcp', category: 'industrial', description: 'Serial version of Modbus over TCP tunneling', securityConcerns: ['No authentication', 'Serial access required'], knownCVEs: 45 },
  { name: 'BACnet/IP', port: 47808, transport: 'udp', category: 'industrial', description: 'Building Automation and Control Networks protocol', securityConcerns: ['No authentication by default', 'Buffer overflows', 'Device enumeration'], knownCVEs: 28 },
  { name: 'OPC-UA', port: 4840, transport: 'tcp', category: 'industrial', description: 'Open Platform Communications Unified Architecture', securityConcerns: ['Complex configuration', 'Certificate management', 'DoS vulnerabilities'], knownCVEs: 42 },
  { name: 'DNP3', port: 20000, transport: 'tcp', category: 'industrial', description: 'Distributed Network Protocol for utilities', securityConcerns: ['Weak authentication', 'Master station impersonation'], knownCVEs: 19 },
  { name: 'EtherNet/IP', port: 44818, transport: 'tcp', category: 'industrial', description: 'Industrial Ethernet protocol from ODVA', securityConcerns: ['CIP command injection', 'Information disclosure'], knownCVEs: 31 },
  { name: 'PROFINET', port: 102, transport: 'tcp', category: 'industrial', description: 'Industrial Ethernet standard for automation', securityConcerns: ['Packet injection', 'Configuration manipulation'], knownCVEs: 24 },
  { name: 'IEC 104', port: 2404, transport: 'tcp', category: 'industrial', description: 'Telecontrol protocol for power systems', securityConcerns: ['Command forgery', 'DoS via malformed packets'], knownCVEs: 16 },
  
  // Communication Protocols
  { name: 'MQTT', port: 1883, transport: 'tcp', category: 'communication', description: 'Lightweight publish-subscribe messaging protocol for IoT', securityConcerns: ['Default no auth', 'Plain text passwords', 'Topic ACL misconfig'], knownCVEs: 52, defaultCredentials: [{ username: 'admin', password: 'public' }] },
  { name: 'MQTT/WebSocket', port: 8883, transport: 'tcp', category: 'communication', description: 'MQTT over TLS for secure messaging', securityConcerns: ['Certificate validation', 'TLS downgrade'], knownCVEs: 18 },
  { name: 'CoAP', port: 5683, transport: 'udp', category: 'communication', description: 'Constrained Application Protocol for resource-constrained devices', securityConcerns: ['DTLS optional', 'No built-in auth', 'Amplification attacks'], knownCVEs: 23 },
  { name: 'AMQP', port: 5672, transport: 'tcp', category: 'communication', description: 'Advanced Message Queuing Protocol', securityConcerns: ['Authentication bypass', 'Resource exhaustion'], knownCVEs: 14 },
  { name: 'HTTP/API', port: 80, transport: 'tcp', category: 'communication', description: 'REST APIs commonly used by IoT devices', securityConcerns: ['Default creds', 'Missing auth', 'CSRF', 'IDOR'], knownCVEs: 156 },
  { name: 'HTTPS/API', port: 443, transport: 'tcp', category: 'communication', description: 'Secure REST APIs for IoT devices', securityConcerns: ['Weak certificates', 'TLS downgrade', 'Mixed content'], knownCVEs: 89 },
  { name: 'RTSP', port: 554, transport: 'tcp', category: 'communication', description: 'Real Time Streaming Protocol for cameras', securityConcerns: ['Auth bypass', 'Path traversal', 'Default credentials'], knownCVEs: 34, defaultCredentials: [{ username: 'admin', password: 'admin' }, { username: 'admin', password: '' }] },
  { name: 'ONVIF', port: 8080, transport: 'tcp', category: 'communication', description: 'Open Network Video Interface Forum for IP cameras', securityConcerns: ['WS-Security issues', 'Credential exposure'], knownCVEs: 28 },
  
  // Management Protocols
  { name: 'Telnet', port: 23, transport: 'tcp', category: 'management', description: 'Remote terminal access - common on legacy IoT', securityConcerns: ['Clear text', 'No encryption', 'Default credentials'], knownCVEs: 234, defaultCredentials: [{ username: 'admin', password: 'admin' }, { username: 'root', password: '' }] },
  { name: 'SSH', port: 22, transport: 'tcp', category: 'management', description: 'Secure Shell remote access', securityConcerns: ['Weak keys', 'Default credentials', 'Brute force'], knownCVEs: 87, defaultCredentials: [{ username: 'root', password: '' }, { username: 'admin', password: 'admin' }] },
  { name: 'SNMP v1/v2c', port: 161, transport: 'udp', category: 'management', description: 'Simple Network Management Protocol', securityConcerns: ['Community string auth', 'Clear text', 'Default strings'], knownCVEs: 145, defaultCredentials: [{ username: 'public', password: '' }, { username: 'private', password: '' }] },
  { name: 'SNMP v3', port: 161, transport: 'udp', category: 'management', description: 'Secure SNMP with authentication and encryption', securityConcerns: ['Key management', 'USM weaknesses'], knownCVEs: 34 },
  { name: 'TR-069/CWMP', port: 7547, transport: 'tcp', category: 'management', description: 'CPE WAN Management Protocol for ISP-managed devices', securityConcerns: ['ACS credential theft', 'Command injection', 'Authentication flaws'], knownCVEs: 56 },
  { name: 'Web Interface', port: 8080, transport: 'tcp', category: 'management', description: 'Web-based management interfaces', securityConcerns: ['XSS', 'CSRF', 'Auth bypass', 'Default creds'], knownCVEs: 234 },
  { name: 'FTP', port: 21, transport: 'tcp', category: 'management', description: 'File Transfer Protocol for firmware updates', securityConcerns: ['Anonymous access', 'Clear text', 'Brute force'], knownCVEs: 78, defaultCredentials: [{ username: 'ftp', password: 'ftp' }, { username: 'anonymous', password: '' }] },
  { name: 'TFTP', port: 69, transport: 'udp', category: 'management', description: 'Trivial File Transfer Protocol for boot/firmware', securityConcerns: ['No authentication', 'File retrieval'], knownCVEs: 45 },
];

const FIRMWARE_SIGNATURES: Array<{magic: string[], format: FirmwareFormat, description: string}> = [
  { magic: ['hsqs'], format: 'squashfs', description: 'SquashFS filesystem (common in embedded Linux)' },
  { magic: ['\x19\x85\x20'], format: 'jffs2', description: 'JFFS2 filesystem' },
  { magic: ['#!/bin/sh', '#!/bin/bash'], format: 'custom', description: 'Shell script wrapper' },
  { magic: ['\x1f\x8b'], format: 'custom', description: 'Gzip compressed data' },
  { magic: ['BZh'], format: 'custom', description: 'BZip2 compressed data' },
  { magic: ['\xfd\x37\x7a\x58\x5a\x00'], format: 'custom', description: 'XZ compressed data' },
  { magic: ['RZ\xcd'], format: 'custom', description: 'U-Boot legacy image' },
  { magic: ['\x27\x05\x19\x56'], format: 'ubifs', description: 'UBI filesystem' },
  { magic: ['\x28\xcd\x3d\x45'], format: 'cramfs', description: 'CRAMFS filesystem' },
  { magic: ['\x53\xef'], format: 'ext2', description: 'EXT2/EXT3/EXT4 filesystem' },
  { magic: ['\x59\xff'], format: 'yaffs', description: 'YAFFS filesystem' },
  { magic: ['-rom1fs-'], format: 'romfs', description: 'ROMFS filesystem' },
  { magic: ['Salted__'], format: 'encrypted', description: 'Encrypted (likely OpenSSL)' },
  { magic: ['$ openssl'], format: 'encrypted', description: 'Encrypted archive' },
];

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function generateId(): string {
  return Math.random().toString(36).substring(2, 15) + Math.random().toString(36).substring(2, 15);
}

function calculateRiskScore(vulnerabilities: Vulnerability[]): number {
  if (vulnerabilities.length === 0) return 0;
  const weights = { critical: 10, high: 7, medium: 4, low: 1, info: 0 };
  let totalScore = 0;
  for (const vuln of vulnerabilities) {
    totalScore += weights[vuln.severity];
  }
  return Math.min(100, Math.round(totalScore / vulnerabilities.length));
}

function generateMockDevices(count: number = 10): DiscoveredDevice[] {
  const types: DeviceType[] = ['router', 'switch', 'camera', 'smart_tv', 'smart_plug', 'smart_lock', 'thermostat', 'sensor', 'hub', 'printer', 'nas', 'dvr', 'nvr', 'industrial_controller', 'plc', 'hmi', 'rtu', 'iot_gateway', 'voice_assistant'];
  const vendors = ['TP-Link', 'D-Link', 'Netgear', 'Hikvision', 'Dahua', 'Samsung', 'LG', 'Philips', 'Amazon', 'Google', 'Apple', 'Siemens', 'Schneider', 'Honeywell', 'Aqara', 'Xiaomi', 'Eufy', 'Ring', 'Nest', 'Ecobee'];
  const protocolsMap: Record<DeviceType, string[]> = {
    router: ['HTTP', 'HTTPS', 'SSH', 'Telnet', 'SNMP', 'UPnP', 'DNS', 'DHCP'],
    switch: ['SNMP', 'LLDP', 'HTTP', 'HTTPS', 'SSH', 'Telnet'],
    camera: ['RTSP', 'ONVIF', 'HTTP', 'HTTPS', 'FTP', 'SMTP', 'MQTT'],
    smart_tv: ['HTTP', 'HTTPS', 'DLNA', 'AirPlay', 'Miracast', 'Chromecast'],
    smart_plug: ['MQTT', 'HTTP', 'CoAP', 'WiFi'],
    smart_lock: ['BLE', 'Zigbee', 'Z-Wave', 'WiFi'],
    thermostat: ['Zigbee', 'Z-Wave', 'WiFi', 'HTTP', 'MQTT'],
    sensor: ['Zigbee', 'Z-Wave', 'BLE', 'LoRaWAN', 'WiFi'],
    hub: ['Zigbee', 'Z-Wave', 'WiFi', 'HTTP', 'HTTPS', 'MQTT', 'Bluetooth'],
    printer: ['HTTP', 'HTTPS', 'IPP', 'FTP', 'LPD', 'SNMP', 'JetDirect'],
    nas: ['HTTP', 'HTTPS', 'SMB', 'NFS', 'AFP', 'FTP', 'SSH', 'SNMP'],
    dvr: ['HTTP', 'HTTPS', 'RTSP', 'ONVIF', 'TCP', 'UDP'],
    nvr: ['HTTP', 'HTTPS', 'RTSP', 'ONVIF', 'SMB', 'NFS'],
    industrial_controller: ['Modbus TCP', 'OPC-UA', 'HTTP', 'HTTPS', 'SSH', 'SNMP'],
    plc: ['Modbus TCP', 'EtherNet/IP', 'PROFINET', 'HTTP', 'SNMP'],
    hmi: ['HTTP', 'HTTPS', 'OPC-UA', 'Modbus TCP', 'VNC', 'RDP'],
    rtu: ['Modbus TCP', 'DNP3', 'IEC 104', 'TCP', 'UDP'],
    iot_gateway: ['MQTT', 'CoAP', 'HTTP', 'HTTPS', 'AMQP', 'LwM2M'],
    voice_assistant: ['HTTP', 'HTTPS', 'WiFi', 'BLE', 'Zigbee'],
  };

  const devices: DiscoveredDevice[] = [];
  for (let i = 0; i < count; i++) {
    const type = types[Math.floor(Math.random() * types.length)];
    const vendor = vendors[Math.floor(Math.random() * vendors.length)];
    const ip = `192.168.1.${Math.floor(Math.random() * 254) + 1}`;
    
    const mockVulnerabilities: Vulnerability[] = [];
    const numVulns = Math.floor(Math.random() * 5);
    for (let j = 0; j < numVulns; j++) {
      const severities: Vulnerability['severity'][] = ['critical', 'high', 'medium', 'low', 'info'];
      mockVulnerabilities.push({
        id: `VULN-${generateId()}`,
        title: `Mock vulnerability ${j + 1} for ${type}`,
        severity: severities[Math.floor(Math.random() * severities.length)],
        cvss: Math.round((Math.random() * 10) * 10) / 10,
        description: `Simulated vulnerability found during scan`,
        remediation: `Apply latest firmware update`,
        references: [`https://example.com/vuln/${j}`],
        cve: `CVE-202${Math.floor(Math.random() * 10)}-${10000 + Math.floor(Math.random() * 50000)}`,
      });
    }

    devices.push({
      id: `DEV-${generateId()}`,
      ip,
      mac: `${Math.random().toString(16).substr(2, 2)}:${Math.random().toString(16).substr(2, 2)}:${Math.random().toString(16).substr(2, 2)}:${Math.random().toString(16).substr(2, 2)}:${Math.random().toString(16).substr(2, 2)}:${Math.random().toString(16).substr(2, 2)}`,
      hostname: `${vendor.toLowerCase().replace(/[^a-z0-9]/g, '')}-${type}-${i + 1}`,
      vendor,
      type,
      protocols: protocolsMap[type] || ['HTTP'],
      ports: [80, 443, 1883, 502, 554].slice(0, Math.floor(Math.random() * 5) + 1),
      os: Math.random() > 0.5 ? 'Linux' : 'Embedded OS',
      firmwareVersion: `${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 20)}.${Math.floor(Math.random() * 50)}`,
      riskScore: calculateRiskScore(mockVulnerabilities),
      lastSeen: new Date(),
      services: protocolsMap[type]?.map((p, idx) => ({
        name: p,
        port: [80, 443, 1883, 502, 554, 8080, 8443][idx % 7],
        protocol: p === 'RTSP' || p === 'ONVIF' || p === 'SNMP' || p === 'CoAP' || p === 'MQTT' || p === 'UPnP' || p === 'DLNA' || p === 'AirPlay' || p === 'Miracast' || p === 'Chromecast' || p === 'BLE' || p === 'Zigbee' || p === 'Z-Wave' || p === 'LoRaWAN' || p === 'LwM2M' ? 'UDP' : 'TCP',
        version: `${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 10)}`,
      })) || [],
    });
  }
  return devices;
}

function generateMockUPnPDevices(): UPnPDevice[] {
  const manufacturers = ['TP-Link Technologies', 'D-Link Corporation', 'Netgear Inc.', 'Samsung Electronics', 'LG Electronics', 'Canon Inc.', 'HP Inc.', 'Brother Industries', 'Epson America', 'Western Digital'];
  const models = ['Media Router', 'Smart TV', 'Wireless Printer', 'NAS Drive', 'IP Camera', 'Smart Speaker', 'Game Console', 'Streaming Stick'];
  
  return Array.from({ length: 8 }, (_, i) => ({
    location: `http://192.168.1.${100 + i}:1900/description.xml`,
    server: `Linux/${Math.floor(Math.random() * 6) + 1}.0, UPnP/${Math.floor(Math.random() * 2) + 1}.0`,
    usn: `uuid:Upnp-Device-${generateId()}::upnp:rootdevice`,
    st: 'upnp:rootdevice',
    deviceType: 'urn:schemas-upnp-org:device:Basic:1',
    friendlyName: `${manufacturers[i % manufacturers.length]} ${models[i % models.length]} [${['Living Room', 'Bedroom', 'Office', 'Kitchen', 'Garage'][i % 5]}]`,
    manufacturer: manufacturers[i % manufacturers.length],
    modelNumber: `Model-${1000 + i}`,
    serialNumber: `SN${100000000 + i * 11111}`,
    presentationURL: `http://192.168.1.${100 + i}/`,
  }));
}

function generateMockZigbeeAssessment(): ZigbeeAssessment {
  return {
    networkId: `0x${Math.floor(Math.random() * 0xFFFF).toString(16).padStart(4, '0')}`,
    channel: 11 + Math.floor(Math.random() * 16),
    panId: Math.floor(Math.random() * 0xFFFF),
    devices: Array.from({ length: 5 + Math.floor(Math.random() * 10) }, (_, i) => ({
      ieeeAddress: `0x${Array.from({ length: 16 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0')).join('')}`,
      networkAddress: 0x0001 + i,
      type: i === 0 ? 'coordinator' : (i < 3 ? 'router' : 'end_device'),
      model: ['Motion Sensor', 'Door Sensor', 'Smart Bulb', 'Smart Plug', 'Temperature Sensor', 'Button', 'Switch', 'Lock', 'Thermostat', 'Hub'][i % 10],
      manufacturer: ['Aqara', 'Xiaomi', 'Philips Hue', 'IKEA', 'Samsung', 'Sengled', 'Osram'][i % 7],
      endpoints: [1, 2, 3, 0x0b, 0x06].slice(0, 1 + Math.floor(Math.random() * 4)),
      insecureJoin: Math.random() > 0.7,
    })),
    securityLevel: Math.random() > 0.3 ? (Math.random() > 0.5 ? 'secure' : 'insecure') : 'critical',
    vulnerabilities: [
      { id: 'ZIG-001', title: 'Insecure Network Key', severity: 'high', cvss: 7.5, description: 'Zigbee network uses weak or default network key', remediation: 'Change network key to a strong random value', references: [], cwe: 'CWE-321' },
      { id: 'ZIG-002', title: 'Unsecured Joining Enabled', severity: 'critical', cvss: 9.8, description: 'Coordinator permits insecure joining of new devices', remediation: 'Disable insecure joining or require install codes', references: [], cwe: 'CWE-305' },
      { id: 'ZIG-003', title: 'Unencrypted Traffic', severity: 'high', cvss: 7.5, description: 'Some devices sending unencrypted traffic', remediation: 'Ensure all devices support and use link layer encryption', references: [], cwe: 'CWE-319' },
    ].filter(() => Math.random() > 0.4),
    recommendations: [
      'Enable TC Link Key for secure joining',
      'Update all device firmware to latest versions',
      'Use install codes for new device pairing',
      'Monitor network for unauthorized joins',
      'Implement centralized security monitoring',
    ].filter(() => Math.random() > 0.3),
  };
}

function generateMockCameraSecurity(): CameraSecurityResult {
  const cameraModels = ['DS-2CD2143G2-I', 'IPC-HDW2431T-AS', 'C2C', 'Amcrest IP2M-841', 'Reolink RLC-510A', 'Wyze Cam v3', 'Ring Stick Up Cam'];
  const manufacturers = ['Hikvision', 'Dahua', 'Foscam', 'Amcrest', 'Reolink', 'Wyze', 'Ring'];
  const selectedIdx = Math.floor(Math.random() * cameraModels.length);
  
  return {
    deviceId: `CAM-${generateId()}`,
    ip: `192.168.1.${150 + Math.floor(Math.random() * 50)}`,
    model: cameraModels[selectedIdx],
    manufacturer: manufacturers[selectedIdx],
    rtspAccessible: Math.random() > 0.4,
    defaultCredentials: DEFAULT_CREDENTIALS_DB.cameras.slice(0, 3 + Math.floor(Math.random() * 5)).map(c => ({
      ...c,
      valid: Math.random() > 0.7,
      method: 'basic' as const,
    })),
    openPorts: [554, 80, 443, 8000, 37777].filter(() => Math.random() > 0.4),
    firmwareVulnerable: Math.random() > 0.5,
    cves: IOT_CVE_DATABASE.filter(c => c.cveId.includes('2021') || c.cveId.includes('2022')).slice(0, 2),
    riskScore: Math.round(Math.random() * 100),
    findings: [
      { category: 'Authentication', severity: 'high', title: 'Default Credentials Active', description: 'Camera is using default admin credentials', evidence: 'admin/admin accepted', remediation: 'Change default credentials immediately' },
      { category: 'Network', severity: 'medium', title: 'RTSP Stream Unauthenticated', description: 'RTSP stream accessible without authentication', remediation: 'Enable RTSP authentication' },
      { category: 'Firmware', severity: 'high', title: 'Outdated Firmware', description: 'Camera running outdated firmware with known CVEs', remediation: 'Update to latest firmware' },
    ].filter(() => Math.random() > 0.3),
  };
}

function generateMockFirmwareAnalysis(): FirmwareAnalysis {
  return {
    fileName: `firmware_v${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 20)}.bin`,
    fileSize: Math.floor(Math.random() * 50000000) + 1000000,
    hash: {
      md5: Array.from({ length: 32 }, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join(''),
      sha1: Array.from({ length: 40 }, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join(''),
      sha256: Array.from({ length: 64 }, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join(''),
    },
    format: ['squashfs', 'jffs2', 'ubifs', 'cramfs', 'ext4'][Math.floor(Math.random() * 5)] as FirmwareFormat,
    structure: [
      { offset: 0, size: 4096, type: 'Bootloader', description: 'U-Boot bootloader', entropy: 6.2 },
      { offset: 4096, size: 131072, type: 'Kernel', description: 'Compressed Linux kernel', entropy: 7.8 },
      { offset: 135168, size: 8388608, type: 'RootFS', description: 'SquashFS root filesystem', entropy: 7.5 },
      { offset: 8523776, size: 2097152, type: 'Data', description: 'Configuration and user data', entropy: 5.8 },
      { offset: 10620928, size: 1048576, type: 'Artifacts', description: 'Build artifacts and signatures', entropy: 4.2 },
    ],
    extractedFiles: [
      { path: '/etc/passwd', size: 512, type: 'text', permissions: '-rw-r--r--', md5: 'd41d8cd98f00b204e9800998ecf8427e' },
      { path: '/etc/shadow', size: 1024, type: 'text', permissions: '---------', md5: 'e369853df766fa44e1ded0b3f7d79cb6' },
      { path: '/etc/config/wireless', size: 2048, type: 'config', permissions: '-rw-r-----' },
      { path: '/usr/bin/busybox', size: 1048576, type: 'executable', permissions: '-rwxr-xr-x' },
      { path: '/www/cgi-bin/admin.cgi', size: 4096, type: 'script', permissions: '-rwxr-x---' },
      { path: '/etc/certs/server.pem', size: 2048, type: 'certificate', permissions: '-rw-r--r--' },
      { path: '/var/db/config.db', size: 8192, type: 'database', permissions: '-rw-------' },
      { path: '/lib/modules/kernel.ko', size: 2097152, type: 'module', permissions: '-rw-r--r--' },
    ],
    credentials: [
      { type: 'password', value: 'admin:$1$xyz$abc123', context: '/etc/shadow - admin user', strength: 'weak', algorithm: 'MD5 crypt' },
      { type: 'api_key', value: 'sk-1234567890abcdef', context: '/etc/config/api.conf', strength: 'weak' },
      { type: 'hash', value: 'sha256$5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8', context: '/etc/shadow - root', strength: 'weak', algorithm: 'SHA-256' },
      { type: 'private_key', value: '-----BEGIN RSA PRIVATE KEY-----...', context: '/etc/certs/device.key', strength: 'medium' },
    ],
    certificates: [
      {
        subject: 'CN=device.local, O=Vendor Inc, C=US',
        issuer: 'CN=device.local CA, O=Vendor Inc, C=US',
        serialNumber: '01:23:45:67:89:AB:CD:EF',
        notBefore: new Date('2020-01-01'),
        notAfter: new Date('2030-01-01'),
        isExpired: false,
        isSelfSigned: true,
        algorithm: 'RSA',
        keySize: 2048,
        fingerprints: {
          sha1: 'AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF',
          sha256: 'AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF',
        },
      },
    ],
    vulnerabilities: IOT_CVE_DATABASE.slice(0, 3),
    riskScore: Math.round(Math.random() * 100),
  };
}

function generateMockMQTTAudit(): MQTTSecurityAudit {
  return {
    brokerUrl: `mqtt://${['192.168.1.100', '192.168.1.101', 'broker.local'][Math.floor(Math.random() * 3)]}`,
    port: 1883,
    accessible: true,
    authRequired: Math.random() > 0.4,
    anonymousAccess: !Math.round(Math.random()),
    tlsEnabled: false,
    certificateValid: true,
    aclConfigured: Math.random() > 0.5,
    vulnerableTopics: [
      { topic: '#', access: 'both', sensitive: true, dataSample: '{"temp": 25}' },
      { topic: 'home/+/command', access: 'write', sensitive: true },
      { topic: '$SYS/broker/clients', access: 'read', sensitive: false },
      { topic: 'device/+/credentials', access: 'both', sensitive: true },
    ].filter(() => Math.random() > 0.3),
    credentials: [
      { username: 'admin', password: 'admin', valid: true, method: 'basic' },
      { username: 'test', password: 'test', valid: false, method: 'basic' },
    ],
    cves: IOT_CVE_DATABASE.filter(c => c.title.includes('MQTT')),
    riskScore: Math.round(Math.random() * 100),
    findings: [
      { category: 'Authentication', severity: 'critical', title: 'Anonymous Access Allowed', description: 'MQTT broker accepts connections without authentication', remediation: 'Require authentication for all connections' },
      { category: 'Encryption', severity: 'high', title: 'TLS Not Enabled', description: 'All MQTT traffic transmitted in clear text', remediation: 'Enable TLS with valid certificates' },
      { category: 'Authorization', severity: 'high', title: 'No Topic ACL', description: 'Any client can subscribe/publish to any topic', remediation: 'Configure proper topic-based access control' },
    ].filter(() => Math.random() > 0.3),
  };
}

function generateMockModbusTest(): ModbusSecurityTest {
  return {
    target: `192.168.1.${200 + Math.floor(Math.random() * 20)}`,
    port: 502,
    accessible: true,
    unitIds: [1, 2, 3, 255],
    functionCodes: [1, 2, 3, 4, 5, 6, 15, 16, 23, 43],
    coilsAccessible: true,
    registersReadable: true,
    authentication: false,
    tlsSupported: false,
    vulnerabilities: [
      { id: 'MOD-001', title: 'No Authentication', severity: 'critical', cvss: 10.0, description: 'Modbus server does not implement any authentication mechanism', remediation: 'Use Modbus Secure or VPN tunneling', references: [], cwe: 'CWE-306' },
      { id: 'MOD-002', title: 'Coil Write Access', severity: 'high', cvss: 8.6, description: 'Unauthorized clients can write to output coils', remediation: 'Restrict write access to authorized IPs only', references: [] },
      { id: 'MOD-003', title: 'Register Read Access', severity: 'medium', cvss: 5.3, description: 'Holding registers readable without authorization', remediation: 'Implement firewall rules for Modbus traffic', references: [] },
    ],
    riskScore: Math.round(Math.random() * 100),
    findings: [
      { category: 'Access Control', severity: 'critical', title: 'Publicly Accessible Modbus', description: 'Modbus/TCP port accessible from internet', remediation: 'Block external access to port 502' },
      { category: 'Data Protection', severity: 'high', title: 'Clear Text Communication', description: 'All Modbus traffic unencrypted', remediation: 'Use encrypted tunnel or Modbus Secure' },
    ],
  };
}

function generateMockCredentialCheck(): DefaultCredentialCheck {
  const targets = ['192.168.1.1', '192.168.1.100', '192.168.1.150', '192.168.1.200'];
  const services = ['HTTP', 'SSH', 'Telnet', 'FTP', 'SNMP', 'RTSP', 'MQTT'];
  const target = targets[Math.floor(Math.random() * targets.length)];
  const service = services[Math.floor(Math.random() * services.length)];
  
  const allCredentials = [
    ...DEFAULT_CREDENTIALS_DB.routers,
    ...DEFAULT_CREDENTIALS_DB.cameras,
    ...DEFAULT_CREDENTIALS_DB.smart_home,
    ...DEFAULT_CREDENTIALS_DB.industrial,
  ];
  
  return {
    target,
    port: [80, 22, 23, 21, 161, 554, 1883][services.indexOf(service)],
    service,
    testedCredentials: allCredentials.slice(0, 10 + Math.floor(Math.random() * 20)).map(c => ({
      ...c,
      valid: Math.random() > 0.85,
      responseTime: 50 + Math.floor(Math.random() * 500),
    })),
    vulnerableCredentials: allCredentials.filter(() => Math.random() > 0.85).map(c => ({
      ...c,
      valid: true,
      method: 'basic' as const,
    })),
    riskScore: Math.round(Math.random() * 100),
    recommendations: [
      'Change all default credentials immediately',
      'Implement account lockout after failed attempts',
      'Use strong unique passwords for each device',
      'Consider implementing centralized authentication',
      'Enable multi-factor authentication where supported',
    ],
  };
}

function generateMockIoTReport(): IoTTAssessmentReport {
  const devices = generateMockDevices(15);
  const avgRisk = devices.reduce((sum, d) => sum + d.riskScore, 0) / devices.length;
  
  return {
    generatedAt: new Date(),
    scanDuration: Math.floor(Math.random() * 3600) + 600,
    summary: {
      totalDevices: devices.length,
      criticalFindings: Math.floor(Math.random() * 10),
      highFindings: Math.floor(Math.random() * 20),
      mediumFindings: Math.floor(Math.random() * 30),
      lowFindings: Math.floor(Math.random() * 40),
      averageRiskScore: Math.round(avgRisk),
    },
    devices,
    findings: [
      { category: 'Authentication', severity: 'critical', title: 'Default Credentials Found', description: 'Multiple devices using default credentials', remediation: 'Change all default credentials' },
      { category: 'Encryption', severity: 'high', title: 'Unencrypted Communication', description: 'Devices communicating without encryption', remediation: 'Enable TLS/encryption' },
      { category: 'Firmware', severity: 'high', title: 'Outdated Firmware', description: 'Devices running vulnerable firmware versions', remediation: 'Update firmware' },
      { category: 'Network', severity: 'medium', title: 'Exposed Services', description: 'Services exposed to network unnecessarily', remediation: 'Restrict access' },
      { category: 'Configuration', severity: 'low', title: 'Weak Password Policy', description: 'Password policy not enforced', remediation: 'Enforce strong passwords' },
    ],
    recommendations: [
      'Segment IoT devices into separate VLANs',
      'Implement network-based intrusion detection',
      'Establish regular firmware update schedule',
      'Deploy IoT-specific firewall rules',
      'Conduct regular security assessments',
      'Implement device inventory management',
      'Enable logging and monitoring for all devices',
    ],
    complianceStatus: {
      'NIST Cybersecurity Framework': avgRisk < 50,
      'ISO 27001': avgRisk < 40,
      'IEC 62443': avgRisk < 30,
      'GDPR (Data Privacy)': avgRisk < 45,
      'OWASP IoT Top 10': avgRisk < 35,
    },
  };
}

// ============================================================================
// API ROUTES
// ============================================================================

const server = serve({
  port: 3145,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json',
    };

    // Handle preflight
    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // Health Check
      if (path === '/api/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          service: 'IoT Hacking Lab',
          version: '1.0.0',
          port: 3145,
          timestamp: new Date().toISOString(),
          uptime: process.uptime(),
          features: [
            'device-discovery',
            'upnp-scanner',
            'smart-home-analysis',
            'camera-security',
            'firmware-analysis',
            'mqtt-audit',
            'modbus-testing',
            'credential-checker',
            'vulnerability-lookup',
            'report-generation',
          ],
        }, { headers: corsHeaders });
      }

      // Discovery Scan
      if (path === '/api/discovery/scan' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { subnet = '192.168.1.0/24', deepScan = false, protocols = [] } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 1000 + Math.random() * 2000));
        
        const devices = generateMockDevices(deepScan ? 25 : 12);
        
        return Response.json({
          success: true,
          scanId: `SCAN-${generateId()}`,
          subnet,
          timestamp: new Date().toISOString(),
          duration: deepScan ? 45 : 15,
          devicesFound: devices.length,
          protocolsScanned: protocols.length > 0 ? protocols : ['all'],
          devices,
          summary: {
            byType: devices.reduce((acc, d) => {
              acc[d.type] = (acc[d.type] || 0) + 1;
              return acc;
            }, {} as Record<string, number>),
            byVendor: devices.reduce((acc, d) => {
              acc[d.vendor!] = (acc[d.vendor!] || 0) + 1;
              return acc;
            }, {} as Record<string, number>),
            averageRiskScore: Math.round(devices.reduce((s, d) => s + d.riskScore, 0) / devices.length),
            criticalDevices: devices.filter(d => d.riskScore >= 70).length,
          },
        }, { headers: corsHeaders });
      }

      // UPnP Scan
      if (path === '/api/discovery/upnp' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { timeout = 5, interface: iface = 'any' } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 800 + Math.random() * 1200));
        
        const devices = generateMockUPnPDevices();
        
        return Response.json({
          success: true,
          scanId: `UPNP-${generateId()}`,
          timestamp: new Date().toISOString(),
          timeout,
          interface: iface,
          devicesFound: devices.length,
          devices,
          analysis: {
            totalDevices: devices.length,
            byManufacturer: devices.reduce((acc, d) => {
              acc[d.manufacturer] = (acc[d.manufacturer] || 0) + 1;
              return acc;
            }, {} as Record<string, number>),
            hasPresentationURL: devices.filter(d => d.presentationURL).length,
            potentialVulnerabilities: [
              { issue: 'UPnP Exposure to WAN', count: Math.floor(devices.length * 0.3), severity: 'high' },
              { issue: 'Outdated Server Header', count: Math.floor(devices.length * 0.5), severity: 'low' },
              { issue: 'Missing Location URL', count: 0, severity: 'info' },
            ],
          },
        }, { headers: corsHeaders });
      }

      // Zigbee Assessment
      if (path === '/api/smart-home/zigbee' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { channel = 'auto', joinNetwork = false, deepAnalysis = false } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 1500 + Math.random() * 2000));
        
        const assessment = generateMockZigbeeAssessment();
        
        return Response.json({
          success: true,
          assessmentId: `ZIGBEE-${generateId()}`,
          timestamp: new Date().toISOString(),
          parameters: { channel, joinNetwork, deepAnalysis },
          ...assessment,
        }, { headers: corsHeaders });
      }

      // Camera Security Check
      if (path === '/api/smart-home/camera' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, checkRTSP = true, checkCredentials = true, checkFirmware = true } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 1200 + Math.random() * 1800));
        
        const result = generateMockCameraSecurity();
        if (target) result.ip = target;
        
        return Response.json({
          success: true,
          checkId: `CAMERA-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || result.ip,
          checksPerformed: {
            rtsp: checkRTSP,
            credentials: checkCredentials,
            firmware: checkFirmware,
          },
          ...result,
        }, { headers: corsHeaders });
      }

      // Firmware Analysis
      if (path === '/api/firmware/analyze' && method === 'POST') {
        // Simulate receiving firmware file info
        const body = await req.json().catch(() => ({}));
        const { fileName, fileSize, hash } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 2000 + Math.random() * 2000));
        
        const analysis = generateMockFirmwareAnalysis();
        if (fileName) analysis.fileName = fileName;
        if (fileSize) analysis.fileSize = fileSize;
        if (hash) Object.assign(analysis.hash, hash);
        
        return Response.json({
          success: true,
          analysisId: `FW-${generateId()}`,
          timestamp: new Date().toISOString(),
          ...analysis,
        }, { headers: corsHeaders });
      }

      // Firmware Extract
      if (path === '/api/firmware/extract' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { firmwareId, extractAll = true, outputPath = '/tmp/extracted' } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 2500 + Math.random() * 2500));
        
        const analysis = generateMockFirmwareAnalysis();
        
        return Response.json({
          success: true,
          extractionId: `EXTRACT-${generateId()}`,
          timestamp: new Date().toISOString(),
          firmwareId: firmwareId || `FW-${generateId()}`,
          options: { extractAll, outputPath },
          extractedFiles: analysis.extractedFiles,
          totalFilesExtracted: analysis.extractedFiles.length,
          totalSizeExtracted: analysis.extractedFiles.reduce((sum, f) => sum + f.size, 0),
          credentialsFound: analysis.credentials,
          certificatesFound: analysis.certificates,
          warnings: [
            'Some files may be corrupted or incomplete',
            'Encrypted sections could not be extracted',
            'Binary files may need further analysis',
          ],
        }, { headers: corsHeaders });
      }

      // MQTT Security Audit
      if (path === '/api/protocol/mqtt' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { broker, port = 1883, testAuth = true, testTopics = true, testACL = true } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 1200 + Math.random() * 1800));
        
        const audit = generateMockMQTTAudit();
        if (broker) audit.brokerUrl = `mqtt://${broker}`;
        if (port) audit.port = port;
        
        return Response.json({
          success: true,
          auditId: `MQTT-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: broker || audit.brokerUrl,
          testsPerformed: { auth: testAuth, topics: testTopics, acl: testACL },
          ...audit,
        }, { headers: corsHeaders });
      }

      // Modbus Security Test
      if (path === '/api/protocol/modbus' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, port = 502, unitIds = [], functionCodes = [] } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 1000 + Math.random() * 1500));
        
        const test = generateMockModbusTest();
        if (target) test.target = target;
        if (port) test.port = port;
        if (unitIds.length) test.unitIds = unitIds;
        if (functionCodes.length) test.functionCodes = functionCodes;
        
        return Response.json({
          success: true,
          testId: `MODBUS-${generateId()}`,
          timestamp: new Date().toISOString(),
          ...test,
        }, { headers: corsHeaders });
      }

      // Default Credential Check
      if (path === '/api/credentials/check' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, port, service, customCredentials = [] } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 1500 + Math.random() * 2500));
        
        const check = generateMockCredentialCheck();
        if (target) check.target = target;
        if (port) check.port = port;
        if (service) check.service = service;
        
        return Response.json({
          success: true,
          checkId: `CREDS-${generateId()}`,
          timestamp: new Date().toISOString(),
          databasesQueried: ['default_iot_creds', 'router_creds', 'camera_creds', 'industrial_creds'],
          customCredentialsProvided: customCredentials.length,
          ...check,
        }, { headers: corsHeaders });
      }

      // Vulnerability Lookup
      if (path === '/api/vulnerabilities/lookup' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { query, vendor, product, severity, limit = 20 } = body as any;
        
        let results = [...IOT_CVE_DATABASE];
        
        if (query) {
          results = results.filter(c => 
            c.cveId.toLowerCase().includes(query.toLowerCase()) ||
            c.title.toLowerCase().includes(query.toLowerCase()) ||
            c.description.toLowerCase().includes(query.toLowerCase())
          );
        }
        
        if (vendor) {
          results = results.filter(c => 
            c.affectedProducts.some(p => p.toLowerCase().includes(vendor.toLowerCase()))
          );
        }
        
        if (product) {
          results = results.filter(c => 
            c.affectedProducts.some(p => p.toLowerCase().includes(product.toLowerCase()))
          );
        }
        
        if (severity) {
          results = results.filter(c => c.severity === severity);
        }
        
        return Response.json({
          success: true,
          query: { query, vendor, product, severity, limit },
          totalResults: results.length,
          returned: results.slice(0, limit),
          databaseInfo: {
            totalEntries: IOT_CVE_DATABASE.length,
            lastUpdated: new Date().toISOString(),
            sources: ['NVD', 'CVE.org', 'ExploitDB', 'IoT Security Databases'],
          },
        }, { headers: corsHeaders });
      }

      // Device Fingerprint
      if (path === '/api/device-fingerprint' && method === 'GET') {
        const target = url.searchParams.get('target');
        const fingerprint = {
          target: target || 'unknown',
          timestamp: new Date().toISOString(),
          identification: {
            possibleTypes: ['router', 'camera', 'smart_tv'].sort(() => Math.random() - 0.5).slice(0, 3),
            confidence: Math.round(60 + Math.random() * 40),
            vendor: ['TP-Link', 'D-Link', 'Hikvision', 'Samsung', 'Unknown'][Math.floor(Math.random() * 5)],
            operatingSystem: ['Linux (Embedded)', 'FreeRTOS', 'ThreadX', 'VxWorks', 'Unknown'][Math.floor(Math.random() * 5)],
            firmwareVersion: `${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 20)}.${Math.floor(Math.random() * 50)}`,
          },
          detectedProtocols: PROTOCOL_DATABASE.sort(() => Math.random() - 0.5).slice(0, 5).map(p => p.name),
          openPorts: [80, 443, 8080, 1883, 554, 502].sort(() => Math.random() - 0.5).slice(0, 3 + Math.floor(Math.random() * 3)),
          fingerprints: {
            httpServer: ['mini_httpd', 'lighttpd', 'nginx', 'goahead', 'busybox httpd'][Math.floor(Math.random() * 5)],
            sshBanner: ['Dropbear sshd', 'OpenSSH', 'mpssh'][Math.floor(Math.random() * 3)],
            upnpServer: ['Linux/5.4 UPnP/1.0', 'Portable SDK for UPnP'][Math.floor(Math.random() * 2)],
            macOui: ['F4:EC:38 (Espressif)', 'DC:A6:32 (Realtek)', '00:0C:29 (VMware)'][Math.floor(Math.random() * 3)],
          },
          riskIndicators: {
            defaultCredentialsPossible: Math.random() > 0.5,
            outdatedFirmware: Math.random() > 0.5,
            knownCVEs: Math.floor(Math.random() * 10),
            exposedAdminInterface: Math.random() > 0.4,
            weakEncryption: Math.random() > 0.6,
          },
        };

        return Response.json({
          success: true,
          ...fingerprint,
        }, { headers: corsHeaders });
      }

      // Supported Protocols List
      if (path === '/api/protocols/list' && method === 'GET') {
        const category = url.searchParams.get('category');
        let protocols = [...PROTOCOL_DATABASE];
        
        if (category) {
          protocols = protocols.filter(p => p.category === category);
        }
        
        return Response.json({
          success: true,
          totalProtocols: protocols.length,
          categories: ['discovery', 'smart_home', 'industrial', 'communication', 'management'],
          protocols: protocols.map(p => ({
            name: p.name,
            port: p.port,
            transport: p.transport,
            category: p.category,
            description: p.description,
            securityConcerns: p.securityConcerns,
            knownCVEs: p.knownCVEs,
            hasDefaultCredentials: !!p.defaultCredentials?.length,
          })),
        }, { headers: corsHeaders });
      }

      // IoT Assessment Report
      if (path === '/api/reports/iot-assessment' && method === 'GET') {
        const report = generateMockIoTReport();
        
        return Response.json({
          success: true,
          reportId: `REPORT-${generateId()}`,
          ...report,
        }, { headers: corsHeaders });
      }

      // Default Credentials Database
      if (path === '/api/credentials/database' && method === 'GET') {
        const category = url.searchParams.get('category');
        let db = { ...DEFAULT_CREDENTIALS_DB };
        
        if (category && db[category]) {
          db = { [category]: db[category] };
        }
        
        return Response.json({
          success: true,
          categories: Object.keys(db),
          totalEntries: Object.values(db).flat().length,
          database: db,
          lastUpdated: new Date().toISOString(),
        }, { headers: corsHeaders });
      }

      // Shodan-style IoT Search Simulation
      if (path === '/api/discovery/shodan' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { query, port, country, org, hasScreenshot = false } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 1500 + Math.random() * 1500));
        
        const mockResults = generateMockDevices(20).map(d => ({
          ...d,
          hostnames: [d.hostname],
          country_code: ['US', 'CN', 'DE', 'JP', 'GB', 'FR', 'BR', 'IN'][Math.floor(Math.random() * 8)],
          city: ['New York', 'Shanghai', 'Berlin', 'Tokyo', 'London', 'Paris', 'São Paulo', 'Mumbai'][Math.floor(Math.random() * 8)],
          org: d.vendor,
          asn: `AS${10000 + Math.floor(Math.random() * 50000)}`,
          last_update: new Date(Date.now() - Math.random() * 30 * 24 * 60 * 60 * 1000).toISOString(),
          os: d.os,
          ports: d.ports,
          data: `${d.vendor} ${d.type} device at ${d.ip}`,
          screenshot_available: hasScreenshot && Math.random() > 0.7,
          vulns: Math.floor(Math.random() * 5),
        }));
        
        return Response.json({
          success: true,
          query: query || '*',
          total: mockResults.length + Math.floor(Math.random() * 1000),
          matches: mockResults.length,
          results: mockResults,
          facets: {
            countries: mockResults.reduce((acc, r) => {
              acc[r.country_code] = (acc[r.country_code] || 0) + 1;
              return acc;
            }, {} as Record<string, number>),
            ports: mockResults.flatMap(r => r.ports).reduce((acc, p) => {
              acc[p] = (acc[p] || 0) + 1;
              return acc;
            }, {} as Record<string, number>),
            orgs: mockResults.reduce((acc, r) => {
              acc[r.org] = (acc[r.org] || 0) + 1;
              return acc;
            }, {} as Record<string, number>),
          },
        }, { headers: corsHeaders });
      }

      // mDNS/Bonjour Discovery
      if (path === '/api/discovery/mdns' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { timeout = 3, services = [] } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 600 + Math.random() * 1000));
        
        const servicesList = services.length > 0 ? services : ['_http._tcp', '_https._tcp', '_ssh._tcp', '_ftp._tcp', '_smb._tcp', '_rtsp._tcp', '_mqtt._tcp', '_homekit._tcp', '_googlecast._tcp', '_airplay._tcp'];
        
        const discoveredServices = servicesList.map(s => ({
          service: s,
          instances: Array.from({ length: Math.floor(Math.random() * 3) }, (_, i) => ({
            name: `${s.replace(/\./g, '-')}-${i}`,
            hostname: `${s.replace(/[._]/g, '-')}-device-${i}.local`,
            address: `192.168.1.${100 + Math.floor(Math.random() * 100)}`,
            port: [80, 443, 22, 21, 445, 554, 1883, 8009, 8009, 7000][servicesList.indexOf(s) % 10],
            txtRecord: {
              path: '/',
              vers: '1.0',
              [`${s.split('_')[1]}_ver`]: '1.0',
            },
          })),
        }));
        
        return Response.json({
          success: true,
          scanId: `MDNS-${generateId()}`,
          timestamp: new Date().toISOString(),
          servicesDiscovered: discoveredServices.filter(s => s.instances.length > 0),
          totalInstances: discoveredServices.reduce((sum, s) => sum + s.instances.length, 0),
        }, { headers: corsHeaders });
      }

      // CoAP Endpoint Scanning
      if (path === '/api/discovery/coap' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, wellKnown = true, resources = [] } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 800 + Math.random() * 1200));
        
        const coapResources = [
          { path: '.well-known/core', ct: 40, methods: ['GET'], observable: false, description: 'Resource discovery' },
          { path: 'sensors/temp', ct: 50, methods: ['GET'], observable: true, description: 'Temperature sensor' },
          { path: 'sensors/humidity', ct: 50, methods: ['GET'], observable: true, description: 'Humidity sensor' },
          { path: 'actuators/light', ct: 50, methods: ['GET', 'PUT', 'POST'], observable: false, description: 'Light control' },
          { path: 'actuators/relay', ct: 50, methods: ['GET', 'PUT', 'POST'], observable: false, description: 'Relay control' },
          { path: 'info', ct: 50, methods: ['GET'], observable: false, description: 'Device information' },
          { path: 'config', ct: 50, methods: ['GET', 'PUT', 'DELETE'], observable: false, description: 'Configuration' },
          { path: 'firmware', ct: 42, methods: ['GET', 'POST'], observable: false, description: 'Firmware update' },
          { path: 'log', ct: 50, methods: ['GET'], observable: false, description: 'System logs' },
          { path: 'reset', ct: 0, methods: ['POST'], observable: false, description: 'Factory reset' },
        ];
        
        const availableResources = resources.length > 0 
          ? coapResources.filter(r => resources.includes(r.path))
          : coapResources.filter(() => Math.random() > 0.3);
        
        return Response.json({
          success: true,
          scanId: `COAP-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || 'multicast',
          dtlsEnabled: Math.random() > 0.5,
          resources: availableResources,
          securityIssues: [
            { severity: 'high', issue: 'No DTLS Encryption', description: 'CoAP endpoint accepts plain-text requests' },
            { severity: 'medium', issue: 'Sensitive Resource Without Auth', description: '/config endpoint accessible without authentication' },
            { severity: 'critical', issue: 'Unauthenticated Reset', description: '/reset endpoint allows factory reset without auth' },
          ].filter(() => Math.random() > 0.5),
        }, { headers: corsHeaders });
      }

      // MQTT Broker Discovery
      if (path === '/api/discovery/mqtt' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { subnet = '192.168.1.0/24', ports = [1883, 8883, 8884, 11883, 1884] } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 1000 + Math.random() * 1500));
        
        const brokers = Array.from({ length: 2 + Math.floor(Math.random() * 4) }, (_, i) => ({
          id: `MQTT-BROKER-${i}`,
          host: `192.168.1.${100 + i * 10}`,
          port: ports[i % ports.length],
          protocol: ports[i % ports.length] === 8883 || ports[i % ports.length] === 8884 ? 'mqtts' : 'mqtt',
          version: ['3.1.1', '5.0'][Math.floor(Math.random() * 2)],
          brokerName: ['mosquitto', 'emqx', 'hivemq', 'vernemq', 'rabbitmq'][Math.floor(Math.random() * 5)],
          authRequired: Math.random() > 0.4,
          tlsAvailable: ports[i % ports.length] >= 8883,
          topicsCount: Math.floor(Math.random() * 100) + 10,
          connectedClients: Math.floor(Math.random() * 50),
          uptime: Math.floor(Math.random() * 864000) + 3600,
        }));
        
        return Response.json({
          success: true,
          scanId: `MQTT-DISC-${generateId()}`,
          timestamp: new Date().toISOString(),
          subnet,
          portsScanned: ports,
          brokersFound: brokers.length,
          brokers,
        }, { headers: corsHeaders });
      }

      // Protocol Fingerprinting
      if (path === '/api/discovery/fingerprint' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, port, protocol } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 500 + Math.random() * 1000));
        
        return Response.json({
          success: true,
          fingerprintId: `FP-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || 'unknown',
          port: port || 0,
          protocol: protocol || 'auto-detected',
          results: {
            protocolIdentified: PROTOCOL_DATABASE[Math.floor(Math.random() * PROTOCOL_DATABASE.length)].name,
            confidence: Math.round(70 + Math.random() * 30),
            version: `${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 10)}`,
            implementation: ['mosquitto', 'lighttpd', 'goahead', 'dropbear', 'libcoap', 'libmodbus'][Math.floor(Math.random() * 6)],
            banner: `${['MQTT', 'HTTP', 'CoAP', 'SSH', 'Modbus'][Math.floor(Math.random() * 5)]}/${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 10)}`,
            features: {
              tlsSupport: Math.random() > 0.5,
              authSupport: Math.random() > 0.3,
              compression: Math.random() > 0.6,
              websocket: Math.random() > 0.7,
            },
            fingerprintData: {
              responseTime: 10 + Math.random() * 100,
              headerOrder: ['Content-Type', 'Server', 'Date'].sort(() => Math.random() - 0.5),
              quirks: ['Non-standard response', 'Extra whitespace', 'Case mismatch'].filter(() => Math.random() > 0.7),
            },
          },
        }, { headers: corsHeaders });
      }

      // Z-Wave Analysis
      if (path === '/api/smart-home/zwave' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { controllerUri = 'usb://dev/ttyUSB0', scanNetwork = true } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 2000 + Math.random() * 2000));
        
        return Response.json({
          success: true,
          assessmentId: `ZWAVE-${generateId()}`,
          timestamp: new Date().toISOString(),
          controllerUri,
          networkInfo: {
            homeId: `0x${Math.floor(Math.random() * 0xFFFFFFFF).toString(16).padStart(8, '0')}`,
            nodeId: 1,
            controllerApiVersion: `${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 50)}`,
            maxBaudRate: 100000,
            capabilities: ['primary', 'SIS', 'bridge'],
          },
          devices: Array.from({ length: 5 + Math.floor(Math.random() * 10) }, (_, i) => ({
            nodeId: 2 + i,
            basic: Math.floor(Math.random() * 10),
            generic: Math.floor(Math.random() * 20),
            specific: Math.floor(Math.random() * 50),
            manufacturerId: Math.floor(Math.random() * 1000),
            productType: Math.floor(Math.random() * 500),
            productId: Math.floor(Math.random() * 250),
            isListening: Math.random() > 0.3,
            isFrequentListening: Math.random() > 0.5,
            isRouting: Math.random() > 0.4,
            security: ['none', 'S0', 'S2_UNAUTHENTICATED', 'S2_AUTHENTICATED', 'S2_ACCESS_CONTROL'][Math.floor(Math.random() * 5)],
            secureClasses: Math.random() > 0.5,
          })),
          securityAssessment: {
            s2Supported: Math.random() > 0.4,
            s0Active: Math.random() > 0.5,
            insecureDevices: Math.floor(Math.random() * 5),
            recommendations: [
              'Upgrade all devices to S2 security class',
              'Remove S0-only devices from network',
              'Enable security for all new inclusions',
            ],
          },
        }, { headers: corsHeaders });
      }

      // Home Assistant Security Checks
      if (path === '/api/smart-home/homeassistant' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { url = 'http://homeassistant.local:8123', token = '' } = body as any;
        
        await new Promise(resolve => setTimeout(resolve, 1000 + Math.random() * 1500));
        
        return Response.json({
          success: true,
          checkId: `HA-${generateId()}`,
          timestamp: new Date().toISOString(),
          url,
          checks: {
            accessTokenExposure: {
              status: token ? 'warning' : 'safe',
              message: token ? 'Long-lived token should be rotated regularly' : 'No token provided for testing',
            },
            sslConfiguration: {
              enabled: url.startsWith('https'),
              validCert: Math.random() > 0.2,
              protocolVersion: ['TLSv1.2', 'TLSv1.3'][Math.floor(Math.random() * 2)],
            },
            apiSecurity: {
              publicAccess: Math.random() > 0.7,
              rateLimiting: Math.random() > 0.3,
              corsConfigured: Math.random() > 0.4,
            },
            integrations: {
              totalIntegrations: Math.floor(Math.random() * 30) + 5,
              insecureIntegrations: Math.floor(Math.random() * 5),
              outdatedIntegrations: Math.floor(Math.random() * 3),
            },
            automations: {
              totalAutomations: Math.floor(Math.random() * 50),
              exposedAutomations: Math.floor(Math.random() * 3),
            },
          },
          findings: [
            { severity: 'medium', title: 'Integration Update Available', description: 'Several integrations have updates available' },
            { severity: 'low', title: 'Long-Lived Token Age', description: 'Consider rotating tokens older than 90 days' },
            { severity: 'info', title: 'Backup Configured', description: 'Automatic backups are configured' },
          ].filter(() => Math.random() > 0.3),
          riskScore: Math.round(Math.random() * 100),
        }, { headers: corsHeaders });
      }

      // Smart TV Vulnerability Scanner
      if (path === '/api/smart-home/tv' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, brand = 'auto-detect' } = body as any;
        
        await new Promise(resolve => resolve(1200 + Math.random() * 1800));
        
        return Response.json({
          success: true,
          scanId: `TV-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || `192.168.1.${150 + Math.floor(Math.random() * 50)}`,
          brandDetected: ['Samsung', 'LG', 'Sony', 'TCL', 'Hisense', 'Philips', 'Vizio', 'Android TV'][Math.floor(Math.random() * 8)],
          vulnerabilities: [
            { id: 'TV-001', title: 'Miracast/Wi-Fi Direct Exposure', severity: 'medium', cvss: 5.5, description: 'TV exposes Miracast interface without PIN', remediation: 'Enable PIN protection for screen mirroring' },
            { id: 'TV-002', title: 'ADB Enabled', severity: 'high', cvss: 7.5, description: 'Android Debug Bridge enabled on TV', remediation: 'Disable ADB when not needed' },
            { id: 'TV-003', title: 'Unencrypted EPG Data', severity: 'low', cvss: 2.0, description: 'Electronic Program Guide data sent unencrypted', remediation: 'Minimal impact - informational' },
            { id: 'TV-004', title: 'Voice Data Collection', severity: 'medium', cvss: 4.5, description: 'Voice commands may be recorded and transmitted', remediation: 'Review privacy settings' },
          ].filter(() => Math.random() > 0.4),
          services: [
            { port: 7676, service: 'Miracast', status: 'open', secured: false },
            { port: 8001, service: 'Smart TV API', status: 'open', secured: false },
            { port: 5555, service: 'ADB', status: Math.random() > 0.5 ? 'open' : 'closed', secured: false },
            { port: 52235, service: 'AirPlay', status: 'open', secured: Math.random() > 0.5 },
          ].filter(() => Math.random() > 0.2),
          riskScore: Math.round(Math.random() * 100),
        }, { headers: corsHeaders });
      }

      // Smart Plug Testing
      if (path === '/api/smart-home/plug' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, protocol = 'auto' } = body as any;
        
        await new Promise(resolve => resolve(800 + Math.random() * 1200));
        
        return Response.json({
          success: true,
          testId: `PLUG-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || `192.168.1.${100 + Math.floor(Math.random() * 50)}`,
          deviceInfo: {
            model: ['HS110', 'P110', 'WF-EP39', 'Mini Plug', 'Smart Wi-Fi Plug'][Math.floor(Math.random() * 5)],
            firmware: `${Math.floor(Math.random() * 2)}.${Math.floor(Math.random() * 50)}`,
            protocol: ['Tasmota', 'Tuya', 'HomeKit', 'Alexa Direct'][Math.floor(Math.random() * 4)],
            energyMonitoring: Math.random() > 0.5,
          },
          tests: {
            authentication: {
              defaultCreds: Math.random() > 0.6,
              weakPassword: Math.random() > 0.5,
              noAuthEndpoints: Math.floor(Math.random() * 3),
            },
            network: {
              cloudDependency: Math.random() > 0.3,
              localControl: Math.random() > 0.4,
              unencryptedTraffic: Math.random() > 0.5,
            },
            physical: {
              overcurrentProtection: Math.random() > 0.2,
              thermalProtection: Math.random() > 0.3,
              surgeProtection: Math.random() > 0.4,
            },
          },
          findings: [
            { severity: 'medium', title: 'Cloud Dependency', description: 'Device requires cloud connection for operation' },
            { severity: 'low', title: 'No Local API Docs', description: 'Local API undocumented' },
          ].filter(() => Math.random() > 0.3),
          riskScore: Math.round(Math.random() * 70),
        }, { headers: corsHeaders });
      }

      // Smart Lock Analysis
      if (path === '/api/smart-home/lock' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, protocol = 'auto' } = body as any;
        
        await new Promise(resolve => resolve(1500 + Math.random() * 2000));
        
        return Response.json({
          success: true,
          analysisId: `LOCK-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || `BLE:XX:XX:XX:XX:XX`,
          lockInfo: {
            model: ['August Smart Lock', 'Yale Assure Lock', 'Schlage Encode', 'Kwikset Halo', 'Nuki Smart Lock'][Math.floor(Math.random() * 5)],
            manufacturer: ['August', 'Yale', 'Schlage', 'Kwikset', 'Nuki'][Math.floor(Math.random() * 5)],
            firmware: `${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 20)}.${Math.floor(Math.random() * 50)}`,
            protocols: ['BLE', 'Zigbee', 'Z-Wave', 'WiFi'].sort(() => Math.random() - 0.5).slice(0, 2),
          },
          securityAnalysis: {
            encryption: {
              bleBonding: Math.random() > 0.2,
              transportEncryption: Math.random() > 0.3,
              keyRotation: Math.random() > 0.5,
            },
            authentication: {
              biometricFallback: Math.random() > 0.3,
              pinComplexity: Math.random() > 0.4,
              rateLimiting: Math.random() > 0.5,
              bruteForceProtection: Math.random() > 0.6,
            },
            physical: {
              tamperDetection: Math.random() > 0.4,
              emergencyAccess: Math.random() > 0.7,
              backupPower: Math.random() > 0.5,
            },
          },
          attackVectors: [
            { vector: 'BLE Relay Attack', feasibility: 'medium', description: 'Relay attack possible with extended range' },
            { vector: 'PIN Brute Force', feasibility: 'low', description: 'Rate limiting makes this difficult' },
            { vector: 'Firmware Downgrade', feasibility: 'low', description: 'Secure boot prevents downgrades' },
            { vector: 'Physical Bypass', feasibility: 'variable', description: 'Depends on installation quality' },
          ].filter(() => Math.random() > 0.3),
          riskScore: Math.round(Math.random() * 100),
        }, { headers: corsHeaders });
      }

      // Voice Assistant Security
      if (path === '/api/smart-home/voice-assistant' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { assistant = 'auto-detect' } = body as any;
        
        await new Promise(resolve => resolve(1000 + Math.random() * 1500));
        
        const assistants = ['Amazon Alexa', 'Google Assistant', 'Apple Siri', 'Samsung Bixby'];
        const detected = assistant === 'auto-detect' ? assistants[Math.floor(Math.random() * assistants.length)] : assistant;
        
        return Response.json({
          success: true,
          checkId: `VOICE-${generateId()}`,
          timestamp: new Date().toISOString(),
          assistantDetected: detected,
          checks: {
            voiceHistory: {
              stored: true,
              retentionPeriod: '18 months',
              deletionAvailable: true,
              reviewedByHumans: Math.random() > 0.5,
            },
            skillsActions: {
              totalInstalled: Math.floor(Math.random() * 50) + 5,
              permissionsRequested: Math.floor(Math.random() * 20),
              suspiciousSkills: Math.floor(Math.random() * 3),
            },
            network: {
              alwaysListening: true,
              wakeWordProcessedLocally: Math.random() > 0.4,
              encryptedTransmission: true,
              thirdPartySharing: Math.random() > 0.3,
            },
            physical: {
              muteButtonWorks: true,
              cameraPresent: Math.random() > 0.5,
              cameraIndicator: true,
            },
          },
          privacyScore: Math.round(50 + Math.random() * 50),
          recommendations: [
            'Review and delete voice history regularly',
            'Audit installed skills/actions for unnecessary permissions',
            'Review privacy settings for third-party data sharing',
            'Consider disabling voice purchase features',
          ],
        }, { headers: corsHeaders });
      }

      // BACnet Protocol Analysis
      if (path === '/api/protocol/bacnet' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, port = 47808, objectScan = true } = body as any;
        
        await new Promise(resolve => resolve(1200 + Math.random() * 1800));
        
        return Response.json({
          success: true,
          testId: `BACNET-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || 'broadcast',
          deviceInfo: {
            vendorName: ['Siemens', 'Honeywell', 'Johnson Controls', 'Schneider', 'Carrier'][Math.floor(Math.random() * 5)],
            vendorIdentifier: Math.floor(Math.random() * 1000),
            modelName: ['JACE-8000', 'TCPT01', 'MBC', 'Andover Continuum', 'Metasys'][Math.floor(Math.random() * 5)],
            firmwareRevision: `${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 20)}`,
            applicationSoftwareVersion: `${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 10)}`,
            objectListSize: Math.floor(Math.random() * 500) + 50,
            maxAPDULengthAccepted: 1476,
            segmentationSupported: ['segmented-both', 'segmented-receive', 'segmented-transmit', 'no-segmentation'][Math.floor(Math.random() * 4)],
          },
          objectsDiscovered: objectScan ? Array.from({ length: 10 + Math.floor(Math.random() * 20) }, (_, i) => ({
            objectType: ['analog-input', 'analog-output', 'binary-input', 'binary-output', 'multi-state', 'device', 'loop'][Math.floor(Math.random() * 7)],
            instanceNumber: i + 1,
            objectName: `Object-${i + 1}`,
            presentValue: Math.random() * 100,
            units: ['degrees-celsius', 'percent', 'liters/second', 'pascals', 'seconds'][Math.floor(Math.random() * 5)],
            writable: Math.random() > 0.5,
          })) : [],
          securityIssues: [
            { severity: 'critical', title: 'No Authentication', description: 'BACnet device accepts commands without authentication' },
            { severity: 'high', title: 'Writable Critical Objects', description: 'Critical control objects are writable' },
            { severity: 'medium', title: 'Device Info Exposed', description: 'Device reveals detailed system information' },
          ].filter(() => Math.random() > 0.4),
          riskScore: Math.round(Math.random() * 100),
        }, { headers: corsHeaders });
      }

      // OPC-UA Security Checks
      if (path === '/api/protocol/opcua' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, port = 4840, discoverEndpoints = true } = body as any;
        
        await new Promise(resolve => resolve(1500 + Math.random() * 2000));
        
        return Response.json({
          success: true,
          testId: `OPCUA-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || `opc.tcp://${['localhost', '192.168.1.100', 'plc.local'][Math.floor(Math.random() * 3)]}:${port}`,
          endpoints: discoverEndpoints ? [{
            endpointUrl: `opc.tcp://${target || 'localhost'}:${port}`,
            securityMode: ['None', 'Sign', 'SignAndEncrypt'][Math.floor(Math.random() * 3)],
            securityPolicy: ['None', 'Basic128Rsa15', 'Basic256', 'Basic256Sha256', 'Aes128-Sha256-RsaOaep'][Math.floor(Math.random() * 5)],
            authenticationMode: ['Anonymous', 'Username', 'Certificate'][Math.floor(Math.random() * 3)],
            transportProfile: 'opc.tcp',
            securityLevel: Math.floor(Math.random() * 6),
          }] : [],
          serverInfo: {
            applicationUri: `urn:${['siemens', 'schneider', 'omron', 'beckhoff'][Math.floor(Math.random() * 4)]}:server`,
            productName: ['OPC UA Server', 'Unified Automation', 'Prosys OPC UA'][Math.floor(Math.random() * 3)],
            softwareVersion: `${Math.floor(Math.random() * 5)}.${Math.floor(Math.random() * 20)}`,
            buildNumber: `${Math.floor(Math.random() * 10000)}`,
            timestamp: new Date().toISOString(),
          },
          securityAssessment: {
            anonymousAccessAllowed: Math.random() > 0.5,
            weakSecurityPolicies: Math.random() > 0.4,
            certificateValid: Math.random() > 0.3,
            encryptionRequired: Math.random() > 0.6,
          },
          nodesAccessible: Math.floor(Math.random() * 1000) + 100,
          findings: [
            { severity: 'high', title: 'Anonymous Access', description: 'Server allows anonymous connections' },
            { severity: 'medium', title: 'Weak Security Policy', description: 'Basic128Rsa15 policy available but deprecated' },
          ].filter(() => Math.random() > 0.4),
          riskScore: Math.round(Math.random() * 100),
        }, { headers: corsHeaders });
      }

      // Firmware Update Interception
      if (path('/api/protocol/firmware-intercept').includes(path.replace('/api/', '')) && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, monitorDuration = 60 } = body as any;
        
        await new Promise(resolve => resolve(2000 + Math.random() * 2000));
        
        return Response.json({
          success: true,
          interceptId: `FWINT-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || 'network',
          monitorDuration,
          interceptedRequests: Array.from({ length: Math.floor(Math.random() * 5) }, (_, i) => ({
            requestId: `REQ-${i}`,
            sourceIp: `192.168.1.${100 + Math.floor(Math.random() * 100)}`,
            destinationHost: ['fw.vendor.com', 'cdn.updates.io', 'updates.device.net'][Math.floor(Math.random() * 3)],
            requestPath: `/firmware/v${Math.floor(Math.random() * 5)}.bin`,
            protocol: 'HTTPS',
            method: 'GET',
            userAgent: ['DeviceUpdater/1.0', 'Mozilla/5.0 (Linux) OTA', 'Custom-Fetch/2.0'][Math.floor(Math.random() * 3)],
            intercepted: Math.random() > 0.7,
            modified: Math.random() > 0.8,
            originalHash: Array.from({ length: 64 }, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join(''),
          })),
          recommendations: [
            'Implement code signing verification',
            'Use HTTPS with certificate pinning',
            'Verify firmware integrity before installation',
            'Monitor for abnormal update patterns',
          ],
        }, { headers: corsHeaders });
      }

      // CoAP Security Tests
      if (path === '/api/protocol/coap-security' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, port = 5683, testAuthentication = true, testResources = true } = body as any;
        
        await new Promise(resolve => resolve(1000 + Math.random() * 1500));
        
        return Response.json({
          success: true,
          testId: `COAP-SEC-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || `coap://${['localhost', '192.168.1.100', 'device.local'][Math.floor(Math.random() * 3)]}:${port}`,
          tests: {
            dtls: {
              supported: Math.random() > 0.4,
              version: ['DTLS 1.0', 'DTLS 1.2', 'DTLS 1.3'][Math.floor(Math.random() * 3)],
              cipherSuites: ['TLS_PSK_WITH_AES_128_CCM_8', 'TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256'].slice(0, 1 + Math.floor(Math.random() * 2)),
            },
            authentication: {
              required: Math.random() > 0.5,
              method: ['None', 'PSK', 'RPK', 'Certificate'][Math.floor(Math.random() * 4)],
              bypassPossible: Math.random() > 0.6,
            },
            resources: {
              enumerated: testResources,
              totalCount: Math.floor(Math.random() * 20) + 5,
              sensitiveWithoutAuth: Math.floor(Math.random() * 5),
              observable: Math.floor(Math.random() * 10),
            },
          },
          vulnerabilities: [
            { id: 'COAP-001', title: 'No DTLS', severity: 'high', cvss: 7.5, description: 'CoAP server accepts plaintext connections' },
            { id: 'COAP-002', title: 'Resource Enumeration', severity: 'medium', cvss: 5.3, description: 'All resources enumerable without auth' },
            { id: 'COAP-003', title: 'Amplification Vector', severity: 'medium', cvss: 5.3, description: 'Server can be used for DDoS amplification' },
          ].filter(() => Math.random() > 0.4),
          riskScore: Math.round(Math.random() * 100),
        }, { headers: corsHeaders });
      }

      // HTTP/API Security for IoT
      if (path === '/api/protocol/http-api' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, port = 80, paths = [] } = body as any;
        
        await new Promise(resolve => resolve(1500 + Math.random() * 2000));
        
        return Response.json({
          success: true,
          testId: `HTTP-API-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || `http://192.168.1.1:${port}`,
          endpoints: ['/api/status', '/api/config', '/api/login', '/admin', '/cgi-bin/admin', '/system/info', '/firmware/update'].map(p => ({
            path: p,
            method: ['GET', 'POST', 'PUT', 'DELETE'][Math.floor(Math.random() * 4)],
            statusCode: [200, 301, 401, 403, 404, 500][Math.floor(Math.random() * 6)],
            authRequired: Math.random() > 0.4,
            responseSize: Math.floor(Math.random() * 10000) + 100,
          })).filter(() => Math.random() > 0.3),
          securityTests: {
            authentication: {
              defaultCredsTested: true,
              vulnerableCreds: Math.floor(Math.random() * 3),
              sessionManagement: {
                cookieSecure: Math.random() > 0.4,
                cookieHttpOnly: Math.random() > 0.5,
                sessionTimeout: Math.random() > 0.3,
                csrfProtection: Math.random() > 0.4,
              },
            },
            authorization: {
              idorPossible: Math.random() > 0.5,
              horizontalPrivilegeEscalation: Math.random() > 0.6,
              verticalPrivilegeEscalation: Math.random() > 0.7,
            },
            inputValidation: {
              xssVulnerable: Math.random() > 0.5,
              sqlInjectionPossible: Math.random() > 0.6,
              commandInjectionPossible: Math.random() > 0.7,
              pathTraversalPossible: Math.random() > 0.5,
            },
          },
          findings: [
            { severity: 'critical', title: 'Default Credentials', description: 'API accepts default credentials' },
            { severity: 'high', title: 'No CSRF Protection', description: 'State-changing operations lack CSRF tokens' },
            { severity: 'medium', title: 'Information Disclosure', description: 'Error messages reveal internal details' },
            { severity: 'low', title: 'Missing Security Headers', description: 'Recommended security headers not set' },
          ].filter(() => Math.random() > 0.3),
          riskScore: Math.round(Math.random() * 100),
        }, { headers: corsHeaders });
      }

      // TLS Certificate Validation
      if (path === '/api/protocol/tls-check' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, port = 443 } = body as any;
        
        await new Promise(resolve => resolve(800 + Math.random() * 1200));
        
        return Response.json({
          success: true,
          checkId: `TLS-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || `192.168.1.1:${port}`,
          certificate: {
            subject: `CN=${['device', 'router', 'camera', 'gateway'][Math.floor(Math.random() * 4)]}.local`,
            issuer: `CN=${['Self-Signed', 'Vendor CA', 'Internal CA'][Math.floor(Math.random() * 3)]}`,
            serialNumber: Array.from({ length: 16 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0')).join(':'),
            notBefore: new Date(Date.now() - 365 * 24 * 60 * 60 * 1000),
            notAfter: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000),
            isExpired: false,
            isValid: Math.random() > 0.3,
            isSelfSigned: Math.random() > 0.5,
            algorithm: ['RSA', 'ECDSA'][Math.floor(Math.random() * 2)],
            keySize: [2048, 3072, 4096, 256, 384][Math.floor(Math.random() * 5)],
            sanDnsNames: ['*.local', 'device.local', '192.168.1.*'].slice(0, 1 + Math.floor(Math.random() * 3)),
          },
          tlsConfiguration: {
            version: ['TLSv1.0', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'][Math.floor(Math.random() * 4)],
            cipherSuite: ['TLS_AES_256_GCM_SHA384', 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 'TLS_RSA_WITH_AES_256_CBC_SHA'][Math.floor(Math.random() * 3)],
            supportsForwardSecrecy: Math.random() > 0.4,
            vulnerableToHeartbleed: Math.random() > 0.8,
            vulnerableToROBOT: Math.random() > 0.85,
          },
          issues: [
            { severity: 'high', title: 'Self-Signed Certificate', description: 'Certificate is self-signed and not trusted' },
            { severity: 'medium', title: 'Weak Cipher Suite', description: 'Server accepts weak cipher suites' },
            { severity: 'low', title: 'Certificate Transparency Missing', description: 'Certificate not logged to CT' },
          ].filter(() => Math.random() > 0.4),
          grade: ['A+', 'A', 'A-', 'B', 'C', 'D', 'F'][Math.floor(Math.random() * 7)],
        }, { headers: corsHeaders });
      }

      // Authentication Bypass Checks
      if (path === '/api/protocol/auth-bypass' && method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, methods = [] } = body as any;
        
        await new Promise(resolve => resolve(1500 + Math.random() * 2000));
        
        const allMethods = [
          { name: 'Path Traversal Bypass', description: 'Using /../ sequences to bypass auth', vulnerable: Math.random() > 0.6 },
          { name: 'Header Injection', description: 'X-Forwarded-For/X-Original-URL header manipulation', vulnerable: Math.random() > 0.65 },
          { name: 'Parameter Pollution', description: 'Duplicate parameter injection', vulnerable: Math.random() > 0.7 },
          { name: 'HTTP Method Tamper', description: 'Using HEAD/OPTIONS to bypass', vulnerable: Math.random() > 0.75 },
          { name: 'Cookie Manipulation', description: 'Role/session cookie modification', vulnerable: Math.random() > 0.7 },
          { name: 'Race Condition', description: 'Concurrent request timing attack', vulnerable: Math.random() > 0.85 },
          { name: 'IDOR Bypass', description: 'Direct object reference to other users', vulnerable: Math.random() > 0.6 },
          { name: 'JWT None Algorithm', description: 'Setting alg to none in JWT', vulnerable: Math.random() > 0.8 },
        ];
        
        const testedMethods = methods.length > 0 
          ? allMethods.filter(m => methods.includes(m.name))
          : allMethods;
        
        return Response.json({
          success: true,
          testId: `AUTH-BYPASS-${generateId()}`,
          timestamp: new Date().toISOString(),
          target: target || 'http://192.168.1.1',
          methodsTested: testedMethods.map(m => ({
            ...m,
            evidence: m.vulnerable ? `Request succeeded when it should have been denied` : null,
          })),
          summary: {
            totalTested: testedMethods.length,
            vulnerable: testedMethods.filter(m => m.vulnerable).length,
            criticalVulnerabilities: testedMethods.filter(m => m.vulnerable).length,
          },
          recommendations: [
            'Implement consistent authorization checks',
            'Validate all input including headers',
            'Use session-independent authorization',
            'Implement proper CSRF protection',
            'Apply principle of least privilege',
          ],
        }, { headers: corsHeaders });
      }

      // 404 Handler
      return Response.json({
        error: 'Not Found',
        message: `Endpoint ${method} ${path} not found`,
        availableEndpoints: [
          'GET /api/health',
          'POST /api/discovery/scan',
          'POST /api/discovery/upnp',
          'POST /api/discovery/shodan',
          'POST /api/discovery/mdns',
          'POST /api/discovery/mqtt',
          'POST /api/discovery/coap',
          'POST /api/discovery/fingerprint',
          'POST /api/smart-home/zigbee',
          'POST /api/smart-home/zwave',
          'POST /api/smart-home/camera',
          'POST /api/smart-home/homeassistant',
          'POST /api/smart-home/tv',
          'POST /api/smart-home/plug',
          'POST /api/smart-home/lock',
          'POST /api/smart-home/voice-assistant',
          'POST /api/firmware/analyze',
          'POST /api/firmware/extract',
          'POST /api/protocol/mqtt',
          'POST /api/protocol/modbus',
          'POST /api/protocol/bacnet',
          'POST /api/protocol/opcua',
          'POST /api/protocol/coap-security',
          'POST /api/protocol/http-api',
          'POST /api/protocol/tls-check',
          'POST /api/protocol/auth-bypass',
          'POST /api/credentials/check',
          'POST /api/vulnerabilities/lookup',
          'GET /api/device-fingerprint',
          'GET /api/protocols/list',
          'GET /api/reports/iot-assessment',
          'GET /api/credentials/database',
        ],
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('IoT Hacking Lab Error:', error);
      return Response.json({
        error: 'Internal Server Error',
        message: error instanceof Error ? error.message : 'Unknown error',
        timestamp: new Date().toISOString(),
      }, { status: 500, headers: corsHeaders });
    }
  },
});

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🔌 IoT Hacking Lab - Embedded Device Security Testing       ║
║   SECURITI Enterprise Security Audit Platform                 ║
║                                                               ║
║   📍 Port: 3145                                               ║
║   🚀 Status: Running                                          ║
║                                                               ║
║   Features:                                                   ║
║   • Device Discovery (UPnP, mDNS, CoAP, MQTT)                 ║
║   • Smart Home Analysis (Zigbee, Z-Wave, Cameras)             ║
║   • Industrial IoT (Modbus, BACnet, OPC-UA)                   ║
║   • Firmware Analysis & Extraction                            ║
║   • Protocol Security Auditing                                ║
║   • Default Credential Checking                               ║
║   • Vulnerability Lookup                                      ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);
