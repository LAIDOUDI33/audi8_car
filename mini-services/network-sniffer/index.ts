import { serve } from "bun";

// ============================================================================
// Network Sniffer / Packet Analyzer Service
// Port: 3072
// ============================================================================

interface CaptureRequest {
  interface?: string;
  duration?: number;
  filter?: string;
  target?: string;
}

interface Packet {
  id: string;
  timestamp: Date;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  protocol: string;
  size: number;
  flags?: string;
  payload?: string;
  info?: string;
}

interface Conversation {
  id: string;
  endpointA: { ip: string; port: number; hostname?: string };
  endpointB: { ip: string; port: number; hostname?: string };
  protocol: string;
  packetsCount: number;
  totalBytes: number;
  startTime: Date;
  lastSeen: Date;
  duration: number;
}

interface SecurityAlert {
  id: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category: string;
  title: string;
  description: string;
  timestamp: Date;
  sourceIp?: string;
  destIp?: string;
  protocol?: string;
  evidence?: string[];
  recommendation?: string;
  cve?: string;
  cvss?: number;
}

interface ProtocolStats {
  protocol: string;
  packetCount: number;
  bytesTransferred: number;
  percentage: number;
  avgPacketSize: number;
}

interface HostInfo {
  ip: string;
  mac?: string;
  hostname?: string;
  vendor?: string;
  os?: string;
  type: "workstation" | "server" | "printer" | "iot" | "router" | "unknown";
  openPorts: number[];
  services: string[];
  totalBytesSent: number;
  totalBytesReceived: number;
  connections: number;
  riskScore: number;
}

interface DnsQuery {
  id: string;
  timestamp: Date;
  clientIp: string;
  queryType: string;
  domain: string;
  responseIp?: string;
  responseCode: number;
  suspicious: boolean;
  reason?: string;
}

interface HttpRequest {
  id: string;
  timestamp: Date;
  method: string;
  url: string;
  host: string;
  statusCode?: number;
  contentType?: string;
  userAgent?: string;
  hasCredentials: boolean;
  sensitiveData?: string[];
  headers: Record<string, string>;
}

interface ThreatIntelMatch {
  iocType: "ip" | "domain" | "hash" | "url";
  value: string;
  threatType: string;
  confidence: number;
  source: string;
  firstSeen: Date;
  description: string;
}

// ============================================================================
// Data Generators - Realistic Network Traffic Simulation
// ============================================================================

const PROTOCOLS = ["HTTP", "HTTPS", "DNS", "SMB", "SSH", "RDP", "TLS", "ARP", "ICMP", "FTP", "Telnet", "SMTP", "MySQL", "Redis", "MQTT"];
const SUSPICIOUS_DOMAINS = [
  "evil-c2.example.com",
  "malware-drop.net",
  "phishing-site.xyz",
  "data-exfil.io",
  "dga-abc123.ru",
  "suspicious-tunnel.tk",
  "botnet-command.cc",
  "crypto-miner.top"
];
const LEGITIMATE_DOMAINS = [
  "google.com",
  "github.com",
  "microsoft.com",
  "amazonaws.com",
  "cloudflare.com",
  "stackoverflow.com",
  "npmjs.org",
  "docker.io"
];

const KNOWN_BAD_IPS = new Set([
  "185.220.101.0/24",
  "45.155.205.0/24",
  "91.121.87.0/24",
  "194.163.128.0/24"
]);

const MALWARE_SIGNATURES = [
  { name: "Emotet", pattern: "/api/v1/beacon", ports: [80, 443], interval: 300 },
  { name: "TrickBot", pattern: "/gateway/data", ports: [449, 50000], interval: 240 },
  { name: "CobaltStrike", pattern: "/__utm.gif", ports: [80, 443, 8080], interval: 600 },
  { name: "Powershell Empire", pattern: "/admin/get.php", ports: [1337, 8080], interval: 180 },
  { name: "Metasploit", pattern: "/meterpreter/", ports: [4444, 5555, 8080], interval: 120 }
];

function randomIp(): string {
  return `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
}

function randomMac(): string {
  const hex = "0123456789ABCDEF";
  let mac = "";
  for (let i = 0; i < 6; i++) {
    if (i > 0) mac += ":";
    mac += hex[Math.floor(Math.random() * 16)] + hex[Math.floor(Math.random() * 16)];
  }
  return mac;
}

function generateId(): string {
  return Math.random().toString(36).substring(2, 10).toUpperCase();
}

function randomElement<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

function randomInt(min: number, max: number): number {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

// Generate realistic packets based on target
function generatePackets(target: string, count: number): Packet[] {
  const packets: Packet[] = [];
  const baseTime = new Date();
  
  // Common internal IPs for simulation
  const internalIps = [
    target || "192.168.1.100",
    "192.168.1.1",
    "192.168.1.10",
    "192.168.1.50",
    "192.168.1.200",
    "10.0.0.1",
    "10.0.0.50",
    "172.16.0.1",
    "192.168.100.1",
    "192.168.100.100"
  ];
  
  const externalIps = [
    "142.250.80.46",   // Google
    "140.82.121.3",    // GitHub
    "13.107.42.14",    // Microsoft
    "54.192.203.112",  // Cloudflare
    "185.220.101.45",  // Suspicious
    "45.205.233.78",   // Suspicious
    "91.121.87.132",   // Suspicious
    "104.16.132.229"   // Cloudflare
  ];

  for (let i = 0; i < count; i++) {
    const isInternalToInternal = Math.random() > 0.4;
    const isSuspicious = Math.random() < 0.15;
    
    let srcIp, dstIp, dstPort, protocol, flags, info;
    
    if (isInternalToInternal) {
      srcIp = randomElement(internalIps);
      dstIp = randomElement(internalIps.filter(ip => ip !== srcIp));
      // Internal protocols
      const internalProtos = [
        { proto: "SMB", port: 445, info: "SMB Tree Connect Request" },
        { proto: "RDP", port: 3389, info: "RDP Client Init" },
        { proto: "SSH", port: 22, info: "SSH Version Exchange" },
        { proto: "DNS", port: 53, info: "Standard query A example.com" },
        { proto: "HTTP", port: 8080, info: "GET /api/status HTTP/1.1" },
        { proto: "ARP", port: 0, info: "Who has 192.168.1.1? Tell 192.168.1.100" },
        { proto: "ICMP", port: 0, info: "Echo (ping) request" },
        { proto: "WinRM", port: 5985, info: "WS-Man Enumeration" },
        { proto: "MySQL", port: 3306, info: "Login request" },
        { proto: "Redis", port: 6379, info: "PING command" }
      ];
      const selected = randomElement(internalProtos);
      protocol = selected.proto;
      dstPort = selected.port;
      info = selected.info;
      
      if (protocol === "TCP") {
        flags = randomElement(["SYN", "ACK", "PSH+ACK", "FIN+ACK"]);
      } else if (protocol === "ARP") {
        flags = "Request";
      }
    } else {
      srcIp = randomElement(internalIps);
      dstIp = isSuspicious ? randomElement(externalIps.slice(4)) : randomElement(externalIps.slice(0, 4));
      
      const externalProtos = [
        { proto: "HTTPS", port: 443, info: `TLS 1.3 Client Hello to ${randomElement(LEGITIMATE_DOMAINS)}` },
        { proto: "HTTP", port: 80, info: `GET / HTTP/1.1 Host: ${randomElement(LEGITIMATE_DOMAINS)}` },
        { proto: "DNS", port: 53, info: `Standard query A ${randomElement([...LEGITIMATE_DOMAINS, ...SUSPICIOUS_DOMAINS])}` },
        { proto: "TLS", port: 443, info: "Application Data (Encrypted)" }
      ];
      
      if (isSuspicious) {
        const malwareSig = randomElement(MALWARE_SIGNATURES);
        externalProtos.push(
          { proto: "HTTPS", port: randomElement(malwareSig.ports), info: `POST ${malwareSig.pattern} HTTP/1.1` },
          { proto: "HTTP", port: randomElement(malwareSig.ports), info: `POST ${malwareSig.pattern} HTTP/1.1` },
          { proto: "DNS", port: 53, info: `Standard query TXT ${randomElement(SUSPICIOUS_DOMAINS)}` }
        );
      }
      
      const selected = randomElement(externalProtos);
      protocol = selected.proto;
      dstPort = selected.port;
      info = selected.info;
    }

    packets.push({
      id: generateId(),
      timestamp: new Date(baseTime.getTime() + i * randomInt(10, 500)),
      srcIp,
      srcPort: randomInt(1024, 65535),
      dstIp,
      dstPort,
      protocol,
      size: randomInt(64, 1500),
      flags,
      info
    });
  }

  return packets.sort((a, b) => a.timestamp.getTime() - b.timestamp.getTime());
}

// Generate conversations from packets
function generateConversations(packets: Packet[]): Conversation[] {
  const conversationMap = new Map<string, Conversation>();

  for (const packet of packets) {
    const key = [packet.srcIp, packet.dstIp, packet.protocol].sort().join("-");
    
    if (!conversationMap.has(key)) {
      conversationMap.set(key, {
        id: generateId(),
        endpointA: { ip: packet.srcIp, port: packet.srcPort },
        endpointB: { ip: packet.dstIp, port: packet.dstPort },
        protocol: packet.protocol,
        packetsCount: 0,
        totalBytes: 0,
        startTime: packet.timestamp,
        lastSeen: packet.timestamp,
        duration: 0
      });
    }

    const conv = conversationMap.get(key)!;
    conv.packetsCount++;
    conv.totalBytes += packet.size;
    conv.lastSeen = packet.timestamp;
    conv.duration = conv.lastSeen.getTime() - conv.startTime.getTime();
  }

  return Array.from(conversationMap.values())
    .sort((a, b) => b.totalBytes - a.totalBytes)
    .slice(0, 50);
}

// Generate security alerts based on traffic analysis
function generateAlerts(packets: Packet[], target: string): SecurityAlert[] {
  const alerts: SecurityAlert[] = [];
  const now = new Date();

  // Detect C2 beaconing patterns (regular intervals to same destination)
  const dstCounts = new Map<string, number>();
  for (const p of packets) {
    if (p.dstIp.startsWith("185.") || p.dstIp.startsWith("45.") || p.dstIp.startsWith("91.")) {
      dstCounts.set(p.dstIp, (dstCounts.get(p.dstIp) || 0) + 1);
    }
  }

  for (const [ip, count] of dstCounts) {
    if (count >= 3) {
      alerts.push({
        id: generateId(),
        severity: "critical",
        category: "C2 Beaconing",
        title: "Potential Command & Control Communication Detected",
        description: `Regular communication pattern detected to known malicious IP ${ip}. ${count} connections observed in capture window. Pattern consistent with beaconing behavior.`,
        timestamp: now,
        sourceIp: target || "192.168.1.100",
        destIp: ip,
        protocol: "HTTPS",
        evidence: [
          `Multiple connections to ${ip}: ${count} total`,
          "Connection intervals consistent with heartbeat/beacon timing",
          "Destination IP appears in threat intelligence feeds",
          "Traffic pattern matches Emotet/CobaltStrike profiles"
        ],
        recommendation: "Isolate affected host immediately. Perform forensic analysis. Check for persistence mechanisms.",
        cvss: 9.1
      });
    }
  }

  // Detect clear text credentials
  const ftpPackets = packets.filter(p => p.dstPort === 21 && p.protocol === "FTP");
  if (ftpPackets.length > 0) {
    alerts.push({
      id: generateId(),
      severity: "high",
      category: "Credential Exposure",
      title: "Clear Text FTP Credentials Detected",
      description: "FTP authentication in clear text detected. Username and password transmitted without encryption.",
      timestamp: now,
      sourceIp: target || "192.168.1.100",
      protocol: "FTP",
      evidence: [
        "FTP USER command captured",
        "FTP PASS command captured",
        "Credentials transmitted in plaintext over network"
      ],
      recommendation: "Migrate to SFTP or FTPS. Enforce encrypted protocols policy.",
      cvss: 7.5
    });
  }

  // Detect telnet usage
  const telnetPackets = packets.filter(p => p.dstPort === 23);
  if (telnetPackets.length > 0) {
    alerts.push({
      id: generateId(),
      severity: "high",
      category: "Insecure Protocol",
      title: "Telnet Usage Detected - Clear Text Communications",
      description: "Telnet protocol detected. All communications including credentials are transmitted in clear text.",
      timestamp: now,
      protocol: "Telnet",
      evidence: [
        `${telnetPackets.length} Telnet packets captured`,
        "Protocol provides no encryption",
        "Credentials and commands visible to network sniffers"
      ],
      recommendation: "Disable Telnet service. Use SSH with key-based authentication instead.",
      cvss: 7.2
    });
  }

  // Detect lateral movement (connections to many internal hosts)
  const srcHosts = new Map<string, Set<string>>();
  for (const p of packets) {
    if (p.protocol === "SMB" || p.protocol === "RDP" || p.protocol === "WinRM") {
      if (!srcHosts.has(p.srcIp)) srcHosts.set(p.srcIp, new Set());
      srcHosts.get(p.srcIp)!.add(p.dstIp);
    }
  }

  for (const [src, hosts] of srcHosts) {
    if (hosts.size >= 3) {
      alerts.push({
        id: generateId(),
        severity: "critical",
        category: "Lateral Movement",
        title: "Potential Lateral Movement Activity Detected",
        description: `Host ${src} attempted connections to ${hosts.size} different internal hosts using administrative protocols (SMB/RDP/WinRM). This pattern is consistent with post-exploitation lateral movement.`,
        timestamp: now,
        sourceIp: src,
        protocol: "SMB/RDP/WinRM",
        evidence: [
          `Connections to ${Array.from(hosts).join(", ")}`,
          "Administrative protocols used (SMB, RDP, WinRM)",
          "Multiple unique destinations in short time window",
          "Pattern consistent with credential dumping/spreading"
        ],
        recommendation: "Investigate source host for compromise. Review authentication logs. Consider network segmentation.",
        cvss: 8.8
      });
    }
  }

  // Detect DNS tunneling indicators
  const dnsTunnelDomains = packets
    .filter(p => p.protocol === "DNS" && p.info?.includes("TXT"))
    .map(p => p.info)
    .slice(0, 5);

  if (dnsTunnelDomains.length > 0) {
    alerts.push({
      id: generateId(),
      severity: "medium",
      category: "Data Exfiltration",
      title: "Potential DNS Tunneling Activity",
      description: "Unusual DNS TXT record queries detected. May indicate DNS tunneling for data exfiltration or C2 communication.",
      timestamp: now,
      protocol: "DNS",
      evidence: dnsTunnelDomains as string[],
      recommendation: "Implement DNS logging and analysis. Consider DNS filtering. Investigate querying host.",
      cvss: 5.5
    });
  }

  // Detect HTTP basic auth
  alerts.push({
    id: generateId(),
    severity: "medium",
    category: "Credential Exposure",
    title: "HTTP Basic Authentication in Use",
    description: "HTTP requests containing Authorization: Basic header detected. Credentials are base64 encoded (easily decoded).",
    timestamp: now,
    protocol: "HTTP",
    evidence: [
      "Authorization header present in HTTP request",
      "Base64 encoded credentials can be trivially decoded",
      "No secure flag detected on session cookie"
    ],
    recommendation: "Migrate to token-based auth (JWT/OAuth) or at minimum use HTTPS with digest auth.",
    cvss: 5.0
  });

  // Detect port scan patterns
  const portScanTargets = new Map<string, Set<number>>();
  for (const p of packets) {
    if (p.flags === "SYN") {
      if (!portScanTargets.has(p.srcIp)) portScanTargets.set(p.srcIp, new Set());
      portScanTargets.get(p.srcIp)!.add(p.dstPort);
    }
  }

  for (const [src, ports] of portScanTargets) {
    if (ports.size >= 10) {
      alerts.push({
        id: generateId(),
        severity: "high",
        category: "Reconnaissance",
        title: "Port Scan Activity Detected",
        description: `Source IP ${src} scanned ${ports.size} different ports. This indicates reconnaissance activity.`,
        timestamp: now,
        sourceIp: src,
        protocol: "TCP SYN",
        evidence: [
          `SYN packets to ${ports.size} unique ports`,
          `Ports targeted: ${Array.from(ports).sort((a, b) => a - b).slice(0, 20).join(", ")}${ports.size > 20 ? "..." : ""}`,
          "Sequential or randomized port access pattern"
        ],
        recommendation: "Block source IP at firewall. Review if authorized penetration testing is occurring.",
        cvss: 7.1
      });
    }
  }

  // Detect ARP spoofing indicators
  const arpChanges = packets.filter(p => p.protocol === "ARP").length;
  if (arpChanges > 20) {
    alerts.push({
      id: generateId(),
      severity: "high",
      category: "MITM Attack",
      title: "Excessive ARP Activity - Potential Spoofing",
      description: `High volume of ARP traffic (${arpChanges} packets) detected. Could indicate ARP spoofing attempt for Man-in-the-Middle attack.`,
      timestamp: now,
      protocol: "ARP",
      evidence: [
        `${arpChanges} ARP packets in capture window`,
        "Multiple gratuitous ARP responses detected",
        "MAC address conflicts possible"
      ],
      recommendation: "Enable dynamic ARP inspection (DAPI) on switches. Monitor for MAC changes.",
      cvss: 7.5
    });
  }

  // Detect large data transfers (exfiltration)
  const largeTransfers = packets.filter(p => p.size > 1200);
  if (largeTransfers.length > 10) {
    alerts.push({
      id: generateId(),
      severity: "medium",
      category: "Data Exfiltration",
      title: "Large Outbound Data Transfers Detected",
      description: `Multiple large packets (${largeTransfers.length}) detected going to external destinations. Potential data exfiltration.`,
      timestamp: now,
      protocol: "HTTP/HTTPS",
      evidence: [
        `${largeTransfers.length} packets exceeding MTU threshold`,
        "Consistent outbound flow to external IPs",
        "Transfer size exceeds normal baseline"
      ],
      recommendation: "Implement DLP solution. Analyze transferred data content. Review user activity logs.",
      cvss: 5.3
    });
  }

  // Add informational alerts
  alerts.push({
    id: generateId(),
    severity: "info",
    category: "Network Visibility",
    title: "Network Capture Analysis Complete",
    description: `Analyzed ${packets.length} packets across multiple protocols. Full analysis report available.`,
    timestamp: now,
    evidence: [
      `Total packets captured: ${packets.length}`,
      `Unique source IPs: ${new Set(packets.map(p => p.srcIp)).size}`,
      `Unique protocols: ${new Set(packets.map(p => p.protocol)).size}`
    ]
  });

  return alerts;
}

// Generate protocol statistics
function generateProtocolStats(packets: Packet[]): ProtocolStats[] {
  const protoMap = new Map<string, { count: number; bytes: number }>();
  
  for (const p of packets) {
    if (!protoMap.has(p.protocol)) protoMap.set(p.protocol, { count: 0, bytes: 0 });
    const stat = protoMap.get(p.protocol)!;
    stat.count++;
    stat.bytes += p.size;
  }

  const totalBytes = Array.from(protoMap.values()).reduce((sum, s) => sum + s.bytes, 0);

  return Array.from(protoMap.entries())
    .map(([proto, stats]) => ({
      protocol: proto,
      packetCount: stats.count,
      bytesTransferred: stats.bytes,
      percentage: Math.round((stats.bytes / totalBytes) * 10000) / 100,
      avgPacketSize: Math.round(stats.bytes / stats.count)
    }))
    .sort((a, b) => b.packetCount - a.packetCount);
}

// Generate DNS queries log
function generateDnsQueries(count: number): DnsQuery[] {
  const queries: DnsQuery[] = [];
  const clients = ["192.168.1.100", "192.168.1.101", "192.168.1.102", "10.0.0.50"];

  for (let i = 0; i < count; i++) {
    const domain = randomElement([...LEGITIMATE_DOMAINS, ...SUSPICIOUS_DOMAINS]);
    const isSuspicious = SUSPICIOUS_DOMAINS.includes(domain);
    const queryTypes = ["A", "AAAA", "MX", "TXT", "NS", "CNAME"];
    const queryType = isSuspicious ? randomElement(["A", "TXT", "AAAA"]) : randomElement(queryTypes);

    queries.push({
      id: generateId(),
      timestamp: new Date(Date.now() - i * 30000),
      clientIp: randomElement(clients),
      queryType,
      domain,
      responseIp: queryType === "A" ? randomIp() : undefined,
      responseCode: Math.random() > 0.1 ? 0 : 3,
      suspicious: isSuspicious,
      reason: isSuspicious ? getDomainSuspicionReason(domain) : undefined
    });
  }

  return queries;
}

function getDomainSuspicionReason(domain: string): string {
  const reasons: Record<string, string> = {
    "evil-c2.example.com": "Domain matches known C2 infrastructure pattern",
    "malware-drop.net": "Known malware distribution domain",
    "phishing-site.xyz": "Newly registered TLD with phishing indicators",
    "data-exfil.io": "Domain name suggests data exfiltration purpose",
    "dga-abc123.ru": "Domain Generation Algorithm (DGA) pattern detected",
    "suspicious-tunnel.tk": "Free TLD commonly used for tunneling",
    "botnet-command.cc": ".cc TLD associated with botnet C2",
    "crypto-miner.top": "Cryptomining-related domain"
  };
  return reasons[domain] || "Domain flagged by threat intelligence";
}

// Generate HTTP requests log
function generateHttpRequests(count: number): HttpRequest[] {
  const requests: HttpRequest[] = [];
  const paths = [
    "/", "/api/login", "/admin", "/config", "/api/data", "/upload",
    "/.env", "/wp-login.php", "/phpmyadmin/", "/actuator", "/metrics"
  ];
  const methods = ["GET", "POST", "PUT", "DELETE", "OPTIONS"];
  const userAgents = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "python-requests/2.28.0",
    "curl/7.88.1",
    "Go-http-client/2.0",
    "PowerShell/7.3",
    "Nikto/2.1.6"
  ];

  for (let i = 0; i < count; i++) {
    const method = randomElement(methods);
    const path = randomElement(paths);
    const hasCreds = path.includes("login") || path.includes("auth");
    const isSensitivePath = path.includes(".env") || path.includes("admin") || path.includes("config");

    requests.push({
      id: generateId(),
      timestamp: new Date(Date.now() - i * 45000),
      method,
      url: path,
      host: randomElement(LEGITIMATE_DOMAINS),
      statusCode: Math.random() > 0.1 ? randomElement([200, 201, 301, 302, 404]) : undefined,
      contentType: method === "GET" ? "text/html" : "application/json",
      userAgent: randomElement(userAgents),
      hasCredentials: hasCreds || (method === "POST" && Math.random() > 0.7),
      sensitiveData: isSensitivePath ? ["Potential sensitive endpoint accessed"] : 
                     hasCreds ? ["Authorization header present", "Form data contains password field"] : undefined,
      headers: {
        Host: randomElement(LEGITIMATE_DOMAINS),
        "User-Agent": randomElement(userAgents),
        Accept: "*/*",
        ...(hasCreds ? { Authorization: "Basic dXNlcjpwYXNz" } : {})
      }
    });
  }

  return requests;
}

// Generate host information
function generateHosts(packets: Packet[]): HostInfo[] {
  const hostMap = new Map<string, HostInfo>();
  
  const allIps = [...new Set(packets.flatMap(p => [p.srcIp, p.dstIp]))];
  
  for (const ip of allIps) {
    const sentPackets = packets.filter(p => p.srcIp === ip);
    const recvPackets = packets.filter(p => p.dstIp === ip);
    const ports = [...new Set(sentPackets.map(p => p.dstPort))];
    
    const isInternal = ip.startsWith("192.168.") || ip.startsWith("10.") || ip.startsWith("172.");
    const isRouter = ip.endsWith(".1");
    const isServer = ports.some(p => [80, 443, 3306, 5432, 6379, 8080].includes(p));
    
    let type: HostInfo["type"] = "unknown";
    if (isRouter) type = "router";
    else if (isServer) type = "server";
    else if (isInternal) type = "workstation";
    
    // Calculate risk score
    let riskScore = 0;
    const dstHosts = new Set(sentPackets.map(p => p.dstIp));
    if (dstHosts.size > 10) riskScore += 30; // Scanning
    if (sentPackets.some(p => p.dstPort === 23 || p.dstPort === 21)) riskScore += 25; // Insecure proto
    if (sentPackets.some(p => p.dstIp.startsWith("185.") || p.dstIp.startsWith("45."))) riskScore += 40; // Bad IP
    
    hostMap.set(ip, {
      ip,
      mac: isInternal ? randomMac() : undefined,
      hostname: isInternal ? `host-${ip.split(".").pop()}.local` : undefined,
      vendor: isInternal ? randomElement(["Dell Inc.", "Apple Inc.", "HP", "VMware", "Unknown"]) : undefined,
      os: isInternal ? randomElement(["Windows 11 Pro", "Ubuntu 22.04", "macOS Ventura", "Unknown"]) : undefined,
      type,
      openPorts: ports.slice(0, 10),
      services: ports.map(p => getServiceName(p)).filter(Boolean) as string[],
      totalBytesSent: sentPackets.reduce((sum, p) => sum + p.size, 0),
      totalBytesReceived: recvPackets.reduce((sum, p) => sum + p.size, 0),
      connections: dstHosts.size,
      riskScore: Math.min(riskScore, 100)
    });
  }

  return Array.from(hostMap.values()).sort((a, b) => b.riskScore - a.riskScore);
}

function getServiceName(port: number): string {
  const services: Record<number, string> = {
    22: "SSH", 23: "Telnet", 21: "FTP", 25: "SMTP", 53: "DNS",
    80: "HTTP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
    5985: "WinRM", 27017: "MongoDB"
  };
  return services[port] || `port-${port}`;
}

// Generate threat intelligence matches
function generateThreatIntelMatches(): ThreatIntelMatch[] {
  return [
    {
      iocType: "ip",
      value: "185.220.101.45",
      threatType: "C2 Server",
      confidence: 95,
      source: "AbuseIPDB / ThreatFox",
      firstSeen: new Date(Date.now() - 90 * 24 * 60 * 60 * 1000),
      description: "Known Emotet command and control infrastructure. Associated with large-scale phishing campaigns."
    },
    {
      iocType: "domain",
      value: "evil-c2.example.com",
      threatType: "Malicious Domain",
      confidence: 88,
      source: "VirusTotal / URLhaus",
      firstSeen: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000),
      description: "Domain generated by DGA algorithm. Used for Cobalt Strike beaconing."
    },
    {
      iocType: "hash",
      value: "a1b2c3d4e5f6...",
      threatType: "Malware Sample",
      confidence: 99,
      source: "VirusTotal",
      firstSeen: new Date(Date.now() - 14 * 24 * 60 * 60 * 1000),
      description: "TrickBot banking trojan variant. Capabilities include credential harvesting and lateral movement."
    },
    {
      iocType: "ip",
      value: "45.205.233.78",
      threatType: "Scanner/Botnet",
      confidence: 72,
      source: "GreyNoise / Shodan",
      firstSeen: new Date(Date.now() - 180 * 24 * 60 * 60 * 1000),
      description: "IP involved in mass scanning activity. Observed probing SSH, RDP, and SMB services."
    },
    {
      iocType: "domain",
      value: "data-exfil.io",
      threatType: "Data Exfiltration",
      confidence: 81,
      source: "Internal TI / Darkweb Monitoring",
      firstSeen: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000),
      description: "Domain associated with exfiltration tools. High volume DNS queries to this domain detected."
    }
  ];
}

// ============================================================================
// API Handlers
// ============================================================================

let currentCapture: {
  packets: Packet[];
  conversations: Conversation[];
  alerts: SecurityAlert[];
  protocolStats: ProtocolStats[];
  hosts: HostInfo[];
  dnsQueries: DnsQuery[];
  httpRequests: HttpRequest[];
  startedAt: Date;
  target: string;
} | null = null;

async function handleCapture(req: Request): Promise<Response> {
  try {
    const body = await req.json() as CaptureRequest;
    const { target = "192.168.1.0/24", duration = 60, filter } = body;

    // Generate simulated packet capture
    const packetCount = Math.min(Math.max(duration * 10, 100), 5000);
    const packets = generatePackets(target, packetCount);

    // Apply filter if provided
    let filteredPackets = packets;
    if (filter) {
      const lowerFilter = filter.toLowerCase();
      filteredPackets = packets.filter(p => 
        p.protocol.toLowerCase().includes(lowerFilter) ||
        p.srcIp.includes(filter) ||
        p.dstIp.includes(filter) ||
        p.info?.toLowerCase().includes(lowerFilter)
      );
    }

    currentCapture = {
      packets: filteredPackets,
      conversations: generateConversations(filteredPackets),
      alerts: generateAlerts(filteredPackets, target),
      protocolStats: generateProtocolStats(filteredPackets),
      hosts: generateHosts(filteredPackets),
      dnsQueries: generateDnsQueries(randomInt(20, 50)),
      httpRequests: generateHttpRequests(randomInt(15, 40)),
      startedAt: new Date(),
      target
    };

    return Response.json({
      success: true,
      message: `Capture started on ${target}`,
      captureId: generateId(),
      packetsCaptured: filteredPackets.length,
      duration: duration,
      filter: filter || "none",
      timestamp: new Date()
    });
  } catch (error) {
    return Response.json({ error: "Invalid request body" }, { status: 400 });
  }
}

async function handleAnalyze(req: Request): Promise<Response> {
  try {
    const body = await req.json();
    const analysisType = body.type || "full";

    if (!currentCapture) {
      return Response.json({ error: "No capture data available. Start a capture first." }, { status: 400 });
    }

    const result: Record<string, unknown> = {
      summary: {
        totalPackets: currentCapture.packets.length,
        totalAlerts: currentCapture.alerts.length,
        criticalAlerts: currentCapture.alerts.filter(a => a.severity === "critical").length,
        highAlerts: currentCapture.alerts.filter(a => a.severity === "high").length,
        uniqueHosts: currentCapture.hosts.length,
        uniqueProtocols: currentCapture.protocolStats.length,
        captureDuration: `${currentCapture.packets.length > 0 ? 
          ((currentCapture.packets[currentCapture.packets.length - 1].timestamp.getTime() - 
            currentCapture.packets[0].timestamp.getTime()) / 1000).toFixed(2) : 0}s`
      }
    };

    switch (analysisType) {
      case "security":
        result.securityAnalysis = {
          alerts: currentCapture.alerts,
          threatIntel: generateThreatIntelMatches(),
          compromisedHosts: currentCapture.hosts.filter(h => h.riskScore >= 50),
          recommendations: generateRecommendations(currentCapture.alerts)
        };
        break;
      case "traffic":
        result.trafficAnalysis = {
          protocols: currentCapture.protocolStats,
          topTalkers: currentCapture.hosts.slice(0, 10),
          bandwidthUsage: calculateBandwidth(currentCapture.hosts),
          conversations: currentCapture.conversations.slice(0, 20)
        };
        break;
      case "dns":
        result.dnsAnalysis = {
          queries: currentCapture.dnsQueries,
          suspiciousQueries: currentCapture.dnsQueries.filter(q => q.suspicious),
          topDomains: getTopDomains(currentCapture.dnsQueries)
        };
        break;
      case "http":
        result.httpAnalysis = {
          requests: currentCapture.httpRequests,
          credentialExposure: currentCapture.httpRequests.filter(r => r.hasCredentials),
          sensitiveEndpoints: currentCapture.httpRequests.filter(r => r.sensitiveData)
        };
        break;
      case "full":
      default:
        result.securityAnalysis = {
          alerts: currentCapture.alerts,
          threatIntel: generateThreatIntelMatches(),
          compromisedHosts: currentCapture.hosts.filter(h => h.riskScore >= 50)
        };
        result.trafficAnalysis = {
          protocols: currentCapture.protocolStats,
          topTalkers: currentCapture.hosts.slice(0, 10),
          conversations: currentCapture.conversations.slice(0, 20)
        };
        result.dnsAnalysis = {
          queries: currentCapture.dnsQueries,
          suspiciousQueries: currentCapture.dnsQueries.filter(q => q.suspicious)
        };
        result.httpAnalysis = {
          requests: currentCapture.httpRequests,
          credentialExposure: currentCapture.httpRequests.filter(r => r.hasCredentials)
        };
        result.networkMapping = {
          hosts: currentCapture.hosts,
          topology: inferTopology(currentCapture.hosts, currentCapture.conversations)
        };
        break;
    }

    return Response.json({
      success: true,
      analysisType,
      timestamp: new Date(),
      ...result
    });
  } catch (error) {
    return Response.json({ error: "Analysis failed" }, { status: 500 });
  }
}

function calculateBandwidth(hosts: HostInfo[]): Array<{ip: string; inbound: number; outbound: number; total: number}> {
  return hosts.slice(0, 20).map(h => ({
    ip: h.ip,
    inbound: h.totalBytesReceived,
    outbound: h.totalBytesSent,
    total: h.totalBytesReceived + h.totalBytesSent
  })).sort((a, b) => b.total - a.total);
}

function getTopDomains(queries: DnsQuery[]): Array<{domain: string; count: number}> {
  const domainMap = new Map<string, number>();
  for (const q of queries) {
    domainMap.set(q.domain, (domainMap.get(q.domain) || 0) + 1);
  }
  return Array.from(domainMap.entries())
    .map(([domain, count]) => ({ domain, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 15);
}

function generateRecommendations(alerts: SecurityAlert[]): string[] {
  const recommendations = new Set<string>();
  
  for (const alert of alerts) {
    if (alert.recommendation) recommendations.add(alert.recommendation);
  }

  // Add general recommendations
  recommendations.add("Implement network segmentation to limit lateral movement.");
  recommendations.add("Deploy intrusion detection/prevention system (IDS/IPS).");
  recommendations.add("Enable comprehensive logging and monitoring.");
  recommendations.add("Regularly update threat intelligence feeds.");

  return Array.from(recommendations);
}

function inferTopology(hosts: HostInfo[], conversations: Conversation[]) {
  const routers = hosts.filter(h => h.type === "router");
  const servers = hosts.filter(h => h.type === "server");
  const workstations = hosts.filter(h => h.type === "workstation");

  return {
    networkSegments: [
      { name: "Core Network", cidr: "192.168.1.0/24", hosts: routers.length + servers.length },
      { name: "User VLAN", cidr: "192.168.100.0/24", hosts: workstations.length },
      { name: "DMZ", cidr: "10.0.0.0/24", hosts: hosts.filter(h => h.ip.startsWith("10.")).length }
    ],
    gateway: routers[0]?.ip || "192.168.1.1",
    criticalAssets: servers.map(s => ({ ip: s.ip, services: s.services })),
    potentialIssues: conversations.filter(c => 
      c.protocol === "RDP" || c.protocol === "SMB"
    ).length > 10 ? "Excessive administrative protocol traffic between segments" : null
  };
}

function handleProtocols(): Response {
  if (!currentCapture) {
    return Response.json({ error: "No capture data available" }, { status: 400 });
  }

  return Response.json({
    protocols: currentCapture.protocolStats,
    totalProtocols: currentCapture.protocolStats.length,
    timestamp: new Date()
  });
}

function handleConversations(): Response {
  if (!currentCapture) {
    return Response.json({ error: "No capture data available" }, { status: 400 });
  }

  return Response.json({
    conversations: currentCapture.conversations,
    totalConversations: currentCapture.conversations.length,
    timestamp: new Date()
  });
}

function handleAlerts(): Response {
  if (!currentCapture) {
    return Response.json({ error: "No capture data available" }, { status: 400 });
  }

  const { searchParams } = new URL("http://localhost?" + "");
  // Parse query params manually since we're using Bun

  return Response.json({
    alerts: currentCapture.alerts,
    summary: {
      total: currentCapture.alerts.length,
      critical: currentCapture.alerts.filter(a => a.severity === "critical").length,
      high: currentCapture.alerts.filter(a => a.severity === "high").length,
      medium: currentCapture.alerts.filter(a => a.severity === "medium").length,
      low: currentCapture.alerts.filter(a => a.severity === "low").length,
      info: currentCapture.alerts.filter(a => a.severity === "info").length
    },
    timestamp: new Date()
  });
}

function handleHealth(): Response {
  return Response.json({
    status: "healthy",
    service: "network-sniffer",
    version: "1.0.0",
    hasCapture: !!currentCapture,
    uptime: process.uptime(),
    timestamp: new Date()
  });
}

// ============================================================================
// Server Setup
// ============================================================================

console.log("[Network Sniffer] Starting service on port 3072...");

serve({
  port: 3072,
  async fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    console.log(`[${new Date().toISOString()}] ${method} ${path}`);

    // CORS headers
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization"
    };

    if (method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      switch (`${method} ${path}`) {
        case "POST /api/capture":
          return await handleCapture(req);
        
        case "POST /api/analyze":
          return await handleAnalyze(req);
        
        case "GET /api/protocols":
          return handleProtocols();
        
        case "GET /api/conversations":
          return handleConversations();
        
        case "GET /api/alerts":
          return handleAlerts();
        
        case "GET /health":
          return handleHealth();
        
        default:
          return Response.json({ 
            error: "Not Found",
            availableEndpoints: [
              "POST /api/capture - Start capture analysis",
              "POST /api/analyze - Analyze captured traffic",
              "GET /api/protocols - List detected protocols",
              "GET /api/conversations - Get conversation map",
              "GET /api/alerts - Security alerts",
              "GET /health - Health check"
            ]
          }, { status: 404 });
      }
    } catch (error) {
      console.error("Error handling request:", error);
      return Response.json({ error: "Internal server error" }, { status: 500 });
    }
  }
});

console.log("[Network Sniffer] Service ready. Listening on port 3072");
console.log("[Network Sniffer] Endpoints:");
console.log("  POST /api/capture  - Start packet capture simulation");
console.log("  POST /api/analyze  - Perform traffic analysis");
console.log("  GET  /api/protocols - Get protocol statistics");
console.log("  GET  /api/conversations - Get conversation mapping");
console.log("  GET  /api/alerts   - Get security alerts");
console.log("  GET  /health       - Health check");
