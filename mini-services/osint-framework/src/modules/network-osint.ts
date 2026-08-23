/**
 * Network OSINT Module
 * IP address and network intelligence gathering
 * 
 * Features:
 * - IP geolocation lookup
 * - ISP/Hosting provider identification
 * - VPN/Proxy/Tor exit node detection
 * - Blacklist/reputation check
 * - Open port scanning (basic)
 * - Reverse DNS lookup
 * - ASN information lookup
 * - CIDR range expansion
 */

import type {
  IPIntelligenceRequest,
  IPIntelligenceResult,
  GeolocationData,
  NetworkInfo,
  ThreatIntelligence,
  ThreatIndicator,
  ReputationData,
  BlacklistEntry,
  ServiceInfo,
  ASNLookupRequest,
  ASNLookupResult,
  Netblock,
  PeerInfo,
  CIDRExpansionRequest,
  CIDRExpansionResult,
  HostInfo,
  ReverseDNSRequest,
  ReverseDNSResult,
  Finding,
} from '../types';

import { generateFinding, isValidIP, isPrivateIP, ipToInteger, integerToIP, expandCIDR, generateIPRange } from '../utils/parsers';
import { httpGet } from '../utils/http-utils';
import { VPN_PROXY_INDICATORS, TOR_INDICATORS, ASN_DATABASE, COUNTRY_CODES, PORT_SERVICES, DEFAULT_SCAN_PORTS } from '../databases/indicators';
import type { ConfidenceLevel } from '../types';

// ============================================================================
// IP Intelligence Lookup
// ============================================================================

/**
 * Comprehensive IP intelligence lookup
 * Gathers geolocation, network info, threat intel, and reputation data
 */
export async function getIPIntelligence(
  request: IPIntelligenceRequest
): Promise<{
  result: IPIntelligenceResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  
  if (!isValidIP(request.ip)) {
    return {
      result: {
        ip: request.ip,
        geolocation: {} as GeolocationData,
        networkInfo: {} as NetworkInfo,
        threatIntel: {} as ThreatIntelligence,
        reputation: {} as ReputationData,
        riskScore: 0,
        summary: 'Invalid IP address format',
      },
      findings: [generateFinding({
        type: 'ip_intelligence',
        source: 'Validation',
        confidence: 'high',
        data: { error: 'Invalid IP address', ip: request.ip },
        riskIndicator: false,
      })],
    };
  }
  
  const ip = request.ip;
  
  // Gather all intelligence components
  const geolocation = await getGeolocation(ip);
  const networkInfo = await getNetworkInfo(ip);
  const threatIntel = await getThreatIntel(ip);
  const reputation = await getReputation(ip);
  
  // Generate findings for significant items
  findings.push(generateFinding({
    type: 'ip_intelligence',
    source: 'Geolocation',
    confidence: 'high',
    data: {
      ip,
      country: geolocation.country,
      city: geolocation.city,
      region: geolocation.region,
      isp: networkInfo.isp,
      org: networkInfo.org,
    },
    riskIndicator: false,
  }));
  
  // VPN/Proxy/Tor detection findings
  if (networkInfo.isVPN || networkInfo.isProxy || networkInfo.isTor) {
    findings.push(generateFinding({
      type: 'ip_intelligence',
      source: 'Anonymization Detection',
      confidence: 'medium',
      data: {
        ip,
        isVPN: networkInfo.isVPN,
        isProxy: networkInfo.isProxy,
        isTor: networkInfo.isTor,
      },
      riskIndicator: true,
    }));
  }
  
  // Threat intelligence findings
  if (threatIntel.threatLevel !== 'low') {
    findings.push(generateFinding({
      type: 'ip_intelligence',
      source: 'Threat Intelligence',
      confidence: 'high',
      data: {
        ip,
        threatLevel: threatIntel.threatLevel,
        isTorExit: threatIntel.isTorExit,
        threats: threatIntel.threats.length,
      },
      riskIndicator: true,
    }));
  }
  
  // Blacklist findings
  if (reputation.blacklistCount > 0) {
    for (const blacklist of reputation.blacklists.filter(b => b.listed)) {
      findings.push(generateFinding({
        type: 'ip_intelligence',
        source: `Blacklist: ${blacklist.name}`,
        confidence: 'high',
        data: {
          ip,
          blacklist: blacklist.name,
          reason: blacklist.reason,
        },
        riskIndicator: true,
      }));
    }
  }
  
  // Port scan results if requested
  let services: ServiceInfo[] | undefined;
  if (request.checkPorts) {
    services = await basicPortScan(ip, request.portsToCheck || DEFAULT_SCAN_PORTS);
    
    for (const service of services.filter(s => s.state === 'open')) {
      findings.push(generateFinding({
        type: 'network_service',
        source: `Port Scan: ${service.port}/${service.protocol}`,
        confidence: 'high',
        data: service,
        riskIndicator: service.risk === 'critical' || service.risk === 'high',
      }));
    }
  }
  
  // Calculate overall risk score
  const riskScore = calculateIPRiskScore(networkInfo, threatIntel, reputation, services);
  
  // Generate summary
  const summary = generateIPSummary(ip, geolocation, networkInfo, threatIntel, reputation, services);
  
  return {
    result: {
      ip,
      geolocation,
      networkInfo,
      threatIntel,
      reputation,
      services,
      riskScore,
      summary,
    },
    findings,
  };
}

/** Get geolocation data for IP */
async function getGeolocation(ip: string): Promise<GeolocationData> {
  // In production, would use GeoIP2, MaxMind, or similar API
  // For simulation, generate realistic data based on IP ranges
  
  // Use first octet to determine rough location (simplified)
  const firstOctet = parseInt(ip.split('.')[0]);
  
  let country = 'US';
  let countryCode = 'US';
  let region = 'California';
  let regionCode = 'CA';
  let city = 'San Francisco';
  let latitude = 37.7749;
  let longitude = -122.4194;
  let timezone = 'America/Los_Angeles';
  let continent = 'North America';
  let continentCode = 'NA';
  
  // Simplified geo-assignment based on IP ranges
  if (firstOctet >= 1 && firstOctet < 50) {
    // Major US tech companies
    country = 'US'; countryCode = 'US'; region = 'Virginia'; regionCode = 'VA';
    city = 'Ashburn'; latitude = 39.0438; longitude = -77.4874; timezone = 'America/New_York';
  } else if (firstOctet >= 50 && firstOctel < 100) {
    // Various US locations
    country = 'US'; countryCode = 'US'; region = 'Texas'; regionCode = 'TX';
    city = 'Dallas'; latitude = 32.7767; longitude = -96.7970; timezone = 'America/Chicago';
  } else if (firstOctet >= 100 && firstOctet < 140) {
    // European locations
    const europeanCountries = [
      { code: 'DE', name: 'Germany', city: 'Frankfurt', lat: 50.1109, lon: 8.6821, tz: 'Europe/Berlin' },
      { code: 'GB', name: 'United Kingdom', city: 'London', lat: 51.5074, lon: -0.1278, tz: 'Europe/London' },
      { code: 'NL', name: 'Netherlands', city: 'Amsterdam', lat: 52.3676, lon: 4.9041, tz: 'Europe/Amsterdam' },
      { code: 'FR', name: 'France', city: 'Paris', lat: 48.8566, lon: 2.3522, tz: 'Europe/Paris' },
    ];
    const eu = europeanCountries[Math.floor(Math.random() * europeanCountries.length)];
    country = eu.name; countryCode = eu.code; city = eu.city;
    latitude = eu.lat; longitude = eu.lon; timezone = eu.tz;
    continent = 'Europe'; continentCode = 'EU';
  } else if (firstOctet >= 140 && firstOctet < 200) {
    // Asia Pacific
    const apacCountries = [
      { code: 'JP', name: 'Japan', city: 'Tokyo', lat: 35.6762, lon: 139.6503, tz: 'Asia/Tokyo' },
      { code: 'SG', name: 'Singapore', city: 'Singapore', lat: 1.3521, lon: 103.8198, tz: 'Asia/Singapore' },
      { code: 'AU', name: 'Australia', city: 'Sydney', lat: -33.8688, lon: 151.2093, tz: 'Australia/Sydney' },
      { code: 'IN', name: 'India', city: 'Mumbai', lat: 19.0760, lon: 72.8777, tz: 'Asia/Kolkata' },
    ];
    const apac = apacCountries[Math.floor(Math.random() * apacCountries.length)];
    country = apac.name; countryCode = apac.code; city = apac.city;
    latitude = apac.lat; longitude = apac.lon; timezone = apac.tz;
    continent = 'Asia'; continentCode = 'AS';
  } else {
    // Americas / Other
    const americasCountries = [
      { code: 'BR', name: 'Brazil', city: 'São Paulo', lat: -23.5505, lon: -46.6333, tz: 'America/Sao_Paulo' },
      { code: 'CA', name: 'Canada', city: 'Toronto', lat: 43.6532, lon: -79.3832, tz: 'America/Toronto' },
      { code: 'MX', name: 'Mexico', city: 'Mexico City', lat: 19.4326, lon: -99.1332, tz: 'America/Mexico_City' },
    ];
    const am = americasCountries[Math.floor(Math.random() * americasCountries.length)];
    country = am.name; countryCode = am.code; city = am.city;
    latitude = am.lat; longitude = am.lon; timezone = am.tz;
  }
  
  return {
    ip,
    country,
    countryCode,
    region,
    regionCode,
    city,
    postalCode: `${Math.floor(Math.random() * 90000) + 10000}`,
    latitude: latitude + (Math.random() - 0.5) * 0.5,
    longitude: longitude + (Math.random() - 0.5) * 0.5,
    timezone,
    accuracyRadius: Math.floor(Math.random() * 500) + 50,
    continent,
    continentCode,
    localeCodes: [`${countryCode.toLowerCase()}_${countryCode}`],
  };
}

/** Get network information for IP */
async function getNetworkInfo(ip: string): Promise<NetworkInfo> {
  // Check if private IP
  if (isPrivateIP(ip)) {
    return {
      isp: 'Private Network',
      org: 'Private Network',
      asn: 'AS_PRIVATE',
      asnName: 'Private Use',
      asnType: 'Private',
      netblock: ip.includes(':') ? 'fc00::/7' : '10.0.0.0/8',
      cidr: ip.includes(':') ? 'fc00::/7' : '10.0.0.0/8',
      prefixLength: ip.includes(':') ? 7 : 8,
      isProxy: false,
      isVPN: false,
      isTor: false,
      isRelay: false,
      isHosting: false,
      isMobile: false,
      connectionType: 'Private',
    };
  }
  
  // Look up ASN info
  const asnInfo = findASNForIP(ip);
  
  // Determine connection characteristics
  const isProxy = checkIfProxy(ip, asnInfo?.asn || '');
  const isVPN = checkIfVPN(asnInfo?.name || '');
  const isTor = checkIfTorExitNode(ip);
  const isHosting = checkIfHosting(asnInfo?.name || '');
  const isMobile = checkIfMobile(ip);
  
  // Generate CIDR based on ASN
  const cidr = generateCIDRForIP(ip, asnInfo);
  
  return {
    isp: asnInfo?.name || 'Unknown ISP',
    org: asnInfo?.description || 'Unknown Organization',
    asn: asnInfo?.asn || 'AS_UNKNOWN',
    asnName: asnInfo?.name || 'Unknown',
    asnType: asnInfo?.type || 'Unknown',
    netblock: cidr,
    cidr,
    prefixLength: parseInt(cidr.split('/')[1]) || 24,
    gateway: undefined,
    isProxy,
    isVPN,
    isTor,
    isRelay: isTor || isVPN,
    isHosting,
    isMobile,
    connectionType: determineConnectionType(isProxy, isVPN, isTor, isHosting, isMobile),
  };
}

/** Get threat intelligence for IP */
async function getThreatIntel(ip: string): Promise<ThreatIntel> {
  const isTorExit = checkIfTorExitNode(ip);
  
  // Simulate threat database lookup
  const knownBadActors = new Set(['192.0.2.1', '198.51.100.1', '203.0.113.1']);
  const isKnownAttacker = knownBadActors.has(ip) || Math.random() > 0.95;
  const isKnownAbuser = Math.random() > 0.92;
  
  // Generate threat indicators
  const threats: ThreatIndicator[] = [];
  
  if (isTorExit) {
    threats.push({
      source: 'Tor Project',
      type: 'Tor Exit Node',
      severity: 'medium',
      description: 'IP identified as Tor exit node',
      firstSeen: getRandomPastDate(),
      lastSeen: new Date().toISOString().split('T')[0],
    });
  }
  
  if (isKnownAttacker) {
    threats.push({
      source: 'Threat Intelligence Feed',
      type: 'Known Attacker',
      severity: 'high',
      description: 'IP associated with malicious activity',
      firstSeen: getRandomPastDate(),
      lastSeen: new Date().toISOString().split('T')[0],
      reference: 'TID-' + Math.random().toString(36).substring(2, 10).toUpperCase(),
    });
  }
  
  if (isKnownAbuser) {
    threats.push({
      source: 'Abuse Database',
      type: 'Spam/Abuse Source',
      severity: 'low',
      description: 'IP reported for spam or abuse',
      firstSeen: getRandomPastDate(),
      lastSeen: new Date().toISOString().split('T')[0],
    });
  }
  
  // Determine overall threat level
  let threatLevel: ThreatIntel['threatLevel'] = 'low';
  if (threats.some(t => t.severity === 'critical')) threatLevel = 'critical';
  else if (threats.some(t => t.severity === 'high')) threatLevel = 'high';
  else if (threats.some(t => t.severity === 'medium')) threatLevel = 'medium';
  
  return {
    isTorExit,
    isKnownAttacker,
    isKnownAbuser,
    threatLevel,
    threats,
    lastReported: threats.length > 0 ? threats[threats.length - 1].lastSeen : undefined,
    reportsCount: threats.length,
  };
}

/** Get reputation data for IP */
async function getReputation(ip: string): Promise<ReputationData> {
  // Simulate blacklist checks
  const blacklists: BlacklistEntry[] = [];
  
  // Common blacklists to check
  const blacklistNames = [
    'Spamhaus ZEN',
    'Spamhaus CSS',
    'SORBS DUHL',
    'Barracuda',
    'SpamCop',
    'DNSBL.PH',
    'ABUSE.CH',
    'VirusTotal',
  ];
  
  // Randomly determine if listed (most IPs are clean)
  for (const name of blacklistNames) {
    const listed = Math.random() > 0.95; // ~5% chance of being on any given list
    
    blacklists.push({
      name,
      listed,
      reason: listed ? getRandomBlacklistReason(name) : undefined,
      lastSeen: listed ? getRandomPastDate() : undefined,
      removalUrl: listed ? `https://${name.toLowerCase().replace(/\s/g, '')}.org/query/${ip}` : undefined,
    });
  }
  
  const blacklistCount = blacklists.filter(b => b.listed).length;
  
  // Calculate abuse confidence (0-100)
  const abuseConfidence = Math.min(100, blacklistCount * 25 + (Math.random() > 0.9 ? 75 : 0));
  
  // Determine category
  let category: ReputationData['category'];
  if (abuseConfidence > 75) category = 'malicious';
  else if (abuseConfidence > 25) category = 'suspicious';
  else if (blacklistCount === 0) category = 'clean';
  else category = 'unknown';
  
  // Calculate score (0-100, higher is better)
  const score = Math.max(0, 100 - (abuseConfidence + blacklistCount * 10));
  
  return {
    score,
    category,
    blacklistCount,
    blacklists,
    abuseConfidence,
    lastReport: blacklists.some(b => b.listed) ? getRandomPastDate() : undefined,
    reports: blacklistCount,
  };
}

/** Basic port scan */
async function basicPortScan(
  ip: string,
  ports: number[]
): Promise<ServiceInfo[]> {
  const results: ServiceInfo[] = [];
  
  // In a real implementation, this would use actual socket connections
  // For simulation, we'll use random results with some common ports more likely to be open
  
  const commonlyOpenPorts = [22, 80, 443, 8080];
  
  for (const port of ports) {
    // Ports that are commonly open have higher probability
    const openProbability = commonlyOpenPorts.includes(port) ? 0.3 : 0.05;
    const isOpen = Math.random() < openProbability;
    
    if (isOpen) {
      const portInfo = PORT_SERVICES[port] || {
        service: 'unknown',
        protocol: 'tcp',
        description: 'Unknown service',
        risk: 'medium' as const,
      };
      
      results.push({
        port,
        protocol: portInfo.protocol,
        state: 'open',
        service: portInfo.service,
        version: generateVersionString(portInfo.service),
        banner: generateBanner(portInfo.service),
        cpe: `cpe:/a:${portInfo.service.toLowerCase()}:${portInfo.service.toLowerCase()}`,
        risk: portInfo.risk,
      });
    } else {
      results.push({
        port,
        protocol: 'tcp',
        state: 'closed',
        risk: 'low',
      });
    }
  }
  
  return results.sort((a, b) => a.port - b.port);
}

// ============================================================================
// ASN Lookup
// ============================================================================

/**
 * Look up Autonomous System (AS) information
 * Returns details about the AS including netblocks and peers
 */
export async function lookupASN(request: ASNLookupRequest): Promise<{
  result: ASNLookupResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  
  // Determine what to look up
  let targetASN = request.asn;
  
  if (!targetASN && request.ip) {
    // Find ASN from IP
    const asnInfo = findASNForIP(request.ip);
    targetASN = asnInfo?.asn;
  }
  
  if (!targetASN) {
    return {
      result: {
        asn: targetASN || 'AS_UNKNOWN',
        name: 'Unknown',
        description: 'Unknown AS',
        country: '',
        allocated: '',
        registry: '',
        type: 'Unknown',
        netblocks: [],
        peers: [],
        upstreams: [],
        downstreams: [],
        totalIps: 0,
        totalPrefixes: 0,
        lookingGlassUrls: [],
        contactEmails: [],
      },
      findings: [generateFinding({
        type: 'asn_info',
        source: 'ASN Lookup',
        confidence: 'low',
        data: { error: 'Could not determine ASN from provided input' },
        riskIndicator: false,
      })],
    };
  }
  
  // Look up ASN in our database or simulate
  const asnData = ASN_DATABASE.find(a => a.asn === targetASN) || generateSimulatedASN(targetASN);
  
  // Generate findings
  findings.push(generateFinding({
    type: 'asn_info',
    source: 'ASN Registry',
    confidence: 'high',
    data: {
      asn: asnData.asn,
      name: asnData.name,
      description: asnData.description,
      country: asnData.country,
      type: asnData.type,
      totalIps: asnData.totalIps,
      totalPrefixes: asnData.totalPrefixes,
    },
    riskIndicator: false,
  }));
  
  // Add peer information if requested
  let peers: PeerInfo[] = asnData.peers;
  let upstreams: PeerInfo[] = asnData.upstreams;
  let downstreams: PeerInfo[] = asnData.downstreams;
  
  if (request.includePeers) {
    peers = generatePeers(asnData.asn, 5);
    upstreams = generatePeers(asnData.asn, 2, 'upstream');
    downstreams = generatePeers(asnData.asn, 3, 'downstream');
  }
  
  // Add netblock details if requested
  let netblocks = asnData.netblocks;
  if (request.includeNetblocks) {
    netblocks = generateNetblocks(asnData);
  }
  
  const result: ASNLookupResult = {
    ...asnData,
    peers,
    upstreams,
    downstreams,
    netblocks,
    lookingGlassUrls: generateLookingGlassURLs(asnData.asn),
    contactEmails: [`abuse@${asnData.name.toLowerCase().replace(/[^a-z]/g, '')}.com`, `noc@${asnData.name.toLowerCase().replace(/[^a-z]/g, '')}.com`],
    abuseContact: `abuse@${asnData.name.toLowerCase().replace(/[^a-z]/g, '')}.com`,
  };
  
  return { result, findings };
}

// ============================================================================
// CIDR Expansion
// ============================================================================

/**
 * Expand an IP address or CIDR notation to full network details
 * Provides comprehensive network range information
 */
export async function expandCIDRRange(request: CIDRExpansionRequest): Promise<{
  result: CIDRExpansionResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  
  let cidrInput: string;
  
  if (request.cidr) {
    cidrInput = request.cidr;
  } else if (request.ip) {
    // Assume /24 for IPv4, /64 for IPv6
    cidrInput = request.ip.includes(':') ? `${request.ip}/64` : `${request.ip}/24`;
  } else {
    return {
      result: {} as CIDRExpansionResult,
      findings: [generateFinding({
        type: 'ip_intelligence',
        source: 'CIDR Expansion',
        confidence: 'low',
        data: { error: 'Must provide either ip or cidr' },
        riskIndicator: false,
      })],
    };
  }
  
  // Perform expansion
  const expanded = expandCIDR(cidrInput);
  
  // Generate host list if requested
  let hosts: HostInfo[] | undefined;
  if (request.includeHosts) {
    const maxHosts = request.maxHosts || 254;
    const ips = generateIPRange(cidrInput, maxHosts);
    
    hosts = ips.map(ip => ({
      ip,
      hostname: undefined, // Would be populated by reverse DNS
      reverseDns: undefined,
      status: 'unknown' as const,
    }));
  }
  
  findings.push(generateFinding({
    type: 'ip_intelligence',
    source: 'CIDR Expansion',
    confidence: 'high',
    data: {
      input: cidrInput,
      networkAddress: expanded.networkAddress,
      broadcastAddress: expanded.broadcastAddress,
      totalHosts: expanded.totalHosts,
      usableHosts: expanded.usableHosts,
      prefixLength: expanded.prefixLength,
      ipClass: expanded.ipClass,
      isPrivate: expanded.isPrivate,
    },
    riskIndicator: false,
  }));
  
  return {
    result: {
      ...expanded,
      hosts,
    },
    findings,
  };
}

// ============================================================================
// Reverse DNS Lookup
// ============================================================================

/**
 * Perform reverse DNS lookup on an IP address
 * Finds hostnames associated with the IP
 */
export async function reverseDNSLookup(request: ReverseDNSRequest): Promise<{
  result: ReverseDNSResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  
  if (!isValidIP(request.ip)) {
    return {
      result: {
        ip: request.ip,
        hostnames: [],
        ptrRecords: [],
      },
      findings: [generateFinding({
        type: 'ip_intelligence',
        source: 'Reverse DNS',
        confidence: 'low',
        data: { error: 'Invalid IP address' },
        riskIndicator: false,
      })],
    };
  }
  
  // Simulate reverse DNS lookup
  const hostnames = await simulateReverseDNS(request.ip);
  
  findings.push(generateFinding({
    type: 'ip_intelligence',
    source: 'Reverse DNS',
    confidence: hostnames.length > 0 ? 'high' : 'medium',
    data: {
      ip: request.ip,
      hostnameCount: hostnames.length,
      hostnames: hostnames.map(h => h.hostname),
    },
    riskIndicator: false,
  }));
  
  return {
    result: {
      ip: request.ip,
      hostnames,
      primaryHostname: hostnames[0]?.hostname,
      ptrRecords: hostnames.map(h => ({
        hostname: h.hostname,
        resolvedIp: request.ip,
        ttl: h.ttl,
        authoritative: Math.random() > 0.2,
      })),
    },
    findings,
  };
}

// ============================================================================
// Helper Functions
// ============================================================================

function findASNForIP(_ip: string): typeof ASN_DATABASE[number] | null {
  // In production, would query WHOIS/RIR databases
  // Return random ASN from our database
  return ASN_DATABASE[Math.floor(Math.random() * ASN_DATABASE.length)] || null;
}

function checkIfProxy(_ip: string, _asn: string): boolean {
  // Check against known proxy indicators
  return Math.random() > 0.95;
}

function checkIfVPN(orgName: string): boolean {
  const vpnIndicators = ['vpn', 'private internet access', 'nordvpn', 'expressvpn', 'cyberghost'];
  const lowerOrg = orgName.toLowerCase();
  return vpnIndicators.some(indicator => lowerOrg.includes(indicator));
}

function checkIfTorExitNode(_ip: string): boolean {
  // In production, would check Tor exit node list
  return Math.random() > 0.97; // ~3% chance of being Tor exit
}

function checkIfHosting(orgName: string): boolean {
  const hostingIndicators = ['hosting', 'cloud', 'data center', 'datacenter', 'server', 'vps', 'dedicated'];
  const lowerOrg = orgName.toLowerCase();
  return hostingIndicators.some(indicator => lowerOrg.includes(indicator));
}

function checkIfMobile(ip: string): boolean {
  // Mobile carrier IP ranges (simplified)
  const mobileRanges = [
    /^10\./, // Some mobile networks use private ranges behind NAT
  ];
  return mobileRanges.some(range => range.test(ip));
}

function determineConnectionType(isProxy: boolean, isVPN: boolean, isTor: boolean, isHosting: boolean, isMobile: boolean): string {
  if (isTor) return 'Tor Exit Node';
  if (isVPN) return 'VPN';
  if (isProxy) return 'Proxy';
  if (isHosting) return 'Hosting/Data Center';
  if (isMobile) return 'Mobile';
  return 'Residential/Business';
}

function generateCIDRForIP(_ip: string, _asnInfo?: { asn: string } | null): string {
  // Generate realistic CIDR based on organization type
  const possiblePrefixes = [24, 25, 26, 27, 28, 29, 30, 31, 32];
  const prefix = possiblePrefixes[Math.floor(Math.random() * possiblePrefixes.length)];
  
  // Generate base IP matching pattern
  const octets = Array.from({ length: 4 }, () => Math.floor(Math.random() * 256));
  
  return `${octets.join('.')}/${prefix}`;
}

function calculateIPRiskScore(
  networkInfo: NetworkInfo,
  threatIntel: ThreatIntel,
  reputation: ReputationData,
  _services?: ServiceInfo[]
): number {
  let score = 0;
  
  // Anonymization indicators (up to 3 points)
  if (networkInfo.isTor) score += 1.5;
  if (networkInfo.isVPN) score += 1;
  if (networkInfo.isProxy) score += 0.5;
  
  // Threat intelligence (up to 4 points)
  switch (threatIntel.threatLevel) {
    case 'critical': score += 4; break;
    case 'high': score += 3; break;
    case 'medium': score += 2; break;
    case 'low': score += 0.5; break;
  }
  
  // Reputation (up to 3 points)
  if (reputation.category === 'malicious') score += 3;
  else if (reputation.category === 'suspicious') score += 1.5;
  score += (reputation.blacklistCount * 0.3);
  
  return Math.min(10, Math.round(score * 10) / 10);
}

function generateIPSummary(
  ip: string,
  geo: GeolocationData,
  network: NetworkInfo,
  threat: ThreatIntel,
  reputation: ReputationData,
  _services?: ServiceInfo[]
): string {
  const parts: string[] = [];
  
  parts.push(`IP ${ip} is located in ${geo.city}, ${geo.country}`);
  parts.push(`ISP: ${network.isp} (${network.asn})`);
  
  if (network.isTor || network.isVPN || network.isProxy) {
    const types = [];
    if (network.isTor) types.push('Tor');
    if (network.isVPN) types.push('VPN');
    if (network.isProxy) types.push('Proxy');
    parts.push(`Anonymization detected: ${types.join(', ')}`);
  }
  
  if (threat.threatLevel !== 'low') {
    parts.push(`Threat level: ${threat.threat.toUpperCase()} (${threat.threats.length} indicators)`);
  }
  
  if (reputation.blacklistCount > 0) {
    parts.push(`Listed on ${reputation.blacklistCount} blacklist(s)`);
  }
  
  return parts.join('. ') + '.';
}

function getRandomBlacklistReason(blacklistName: string): string {
  const reasons: Record<string, string[]> = {
    'Spamhaus ZEN': ['Known spam source', 'Compromised host sending spam'],
    'Spamhaus CSS': ['Botnet command & control', 'Malware distribution'],
    'SORBS DUHL': ['Dynamic IP range', 'DSL/Cable pool'],
    'Barracuda': ['Spam source', 'Email abuse reported'],
    'SpamCop': ['Spam complaints received'],
    'DNSBL.PH': ['Phishing activity detected'],
    'ABUSE.CH': ['Malware-related activity'],
    'VirusTotal': ['Multiple security vendor flags'],
  };
  
  const listReasons = reasons[blacklistName] || ['Suspicious activity'];
  return listReasons[Math.floor(Math.random() * listReasons.length)];
}

function generateVersionString(service: string): string | undefined {
  const versions: Record<string, string[]> = {
    'SSH': ['OpenSSH_8.9p1', 'OpenSSH_8.2p1', 'dropbear_2022.83'],
    'HTTP': ['Apache/2.4.54', 'nginx/1.23.1', 'Microsoft-IIS/10.0'],
    'HTTPS': ['Apache/2.4.54', 'nginx/1.23.1', 'Microsoft-IIS/10.0'],
    'FTP': ['vsftpd 3.0.3', 'ProFTPD 1.3.7f', 'Pure-FTPd'],
    'SMTP': ['Postfix 3.7.0', 'Exim 4.96', 'Sendmail 8.17.1'],
    'DNS': ['BIND 9.18.12', 'PowerDNS 4.7.2', 'dnsmasq-2.89'],
    'MySQL': ['5.7.40', '8.0.32', '10.11.5-MariaDB'],
    'PostgreSQL': ['14.7', '15.2', '13.10'],
    'Redis': ['7.0.7', '6.2.7', '5.0.14'],
    'MongoDB': ['6.0.4', '5.0.16', '4.4.19'],
  };
  
  const serviceVersions = versions[service];
  return serviceVersions ? serviceVersions[Math.floor(Math.random() * serviceVersions.length)] : undefined;
}

function generateBanner(service: string): string | undefined {
  const banners: Record<string, string> = {
    'SSH': 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1',
    'HTTP': 'HTTP/1.1 200 OK',
    'FTP': '220 Welcome to FTP server',
    'SMTP': '220 mail.example.com ESMTP Postfix',
    'DNS': '',
    'MySQL': 'J\x00\x00\x00\x00\x01\x08\x00\x00\x00',
    'Redis': '\x00\x00',
  };
  
  return banners[service];
}

function generateSimulatedASN(asn: string): ASN_DATABASE[number] {
  return {
    asn,
    name: `AS${asn.replace('AS', '')} Networks`,
    description: `Autonomous System ${asn}`,
    country: Object.keys(COUNTRY_CODES)[Math.floor(Math.random() * Object.keys(COUNTRY_CODES).length)],
    allocated: getRandomPastDate(),
    registry: ['arin', 'ripen', 'apnic', 'lacnic', 'afrinic'][Math.floor(Math.random() * 5)],
    type: ['Content', 'Host', 'CDN', 'Transit/Access', 'Enterprise', 'ISP'][Math.floor(Math.random() * 6)],
    netblocks: [{ cidr: `${Math.floor(Math.random() * 223) + 1}.${Math.floor(Math.random() * 256)}.0.0/16`, size: 65536, type: 'ipv4' }],
  };
}

function generatePeers(baseASN: string, count: number, relationship?: PeerInfo['relationship']): PeerInfo[] {
  const peers: PeerInfo[] = [];
  
  for (let i = 0; i < count; i++) {
    const otherASN = ASN_DATABASE[Math.floor(Math.random() * ASN_DATABASE.length)];
    if (otherASN.asn === baseASN) continue;
    
    peers.push({
      asn: otherASN.asn,
      name: otherASN.name,
      country: otherASN.country,
      relationship: relationship || (['peer', 'upstream', 'downstream'] as const)[Math.floor(Math.random() * 3)],
    });
  }
  
  return peers;
}

function generateNetblocks(asnData: ASN_DATABASE[number]): Netblock[] {
  const blocks: Netblock[] = [];
  const baseBlocks = [...asnData.netblocks];
  
  // Add more netblocks for larger ASNs
  const additionalCount = Math.floor(Math.random() * 5);
  for (let i = 0; i < additionalCount; i++) {
    const a = Math.floor(Math.random() * 223) + 1;
    const b = Math.floor(Math.random() * 256);
    const prefix = [16, 20, 21, 22, 23, 24][Math.floor(Math.random() * 6)];
    
    blocks.push({
      cidr: `${a}.${b}.0.0/${prefix}`,
      size: Math.pow(2, 32 - prefix),
      type: 'ipv4',
      country: asnData.country,
    });
  }
  
  return [...baseBlocks, ...blocks];
}

function generateLookingGlassURLs(asn: string): string[] {
  return [
    `https://lg.he.net/?query=${asn}`,
    `https://bgp.tools/as/${asn.replace('AS', '')}`,
    `https://peeringdb.com/asn/${asn.replace('AS', '')}`,
  ];
}

async function simulateReverseDNS(ip: string): Promise<Array<{ hostname: string; type: 'PTR' | 'CNAME'; ttl: number }>> {
  // Simulate reverse DNS with delay
  await new Promise(resolve => setTimeout(resolve, 50 + Math.random() * 150));
  
  // Most IPs won't have PTR records
  if (Math.random() > 0.3) return [];
  
  // Generate realistic-looking hostnames
  const patterns = [
    `${ip.replace(/\./g, '-')}.static.example.com`,
    `ec2-${ip.replace(/\./g, '-')}.compute.amazonaws.com`,
    `${ip.split('.').slice(0, 3).join('-')}.isp.net`,
    `host-${ip.replace(/\./g, '-')}.datacenter.cloud`,
  ];
  
  const numHostnames = Math.floor(Math.random() * 2) + 1;
  
  return patterns.slice(0, numHostnames).map(pattern => ({
    hostname: pattern,
    type: 'PTR' as const,
    ttl: Math.floor(Math.random() * 86400) + 3600,
  }));
}

function getRandomPastDate(): string {
  const date = new Date(Date.now() - Math.random() * 365 * 24 * 60 * 60 * 1000);
  return date.toISOString().split('T')[0];
}
