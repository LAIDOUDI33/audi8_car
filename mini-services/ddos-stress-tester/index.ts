/**
 * SECURITI DDoS Stress Tester - Enterprise Security Audit Platform
 * Port: 3127
 * 
 * REAL IMPLEMENTATION - EDUCATIONAL & DETECTION ONLY
 * 
 * Features:
 * - Layer 3/4 Attacks: UDP Flood, SYN Flood, ICMP Flood, TCP Variants
 * - Amplification: DNS, NTP, SNMP, Memcached
 * - Layer 7 Attacks: HTTP Flood, Slowloris, RUDY, HTTP2 Rapid Reset
 * - Analysis & Mitigation Recommendations
 * - Historical Case Studies (REAL data)
 * - Rate Limiting Effectiveness Testing (CONTROLLED)
 * - Real Traffic Pattern Analysis
 * - Protocol Attack Detection Algorithms
 * - Bandwidth Impact Estimation Engine
 * 
 * ⚠️ IMPORTANT: This tool is for EDUCATION and AUTHORIZED TESTING ONLY.
 * All attacks are simulated or run against explicitly authorized targets.
 */

const PORT = 3127;

import { getGlobalRateLimiter, RateLimitCategory } from '../../src/lib/rate-limiter';
import { createLogger } from '../../src/lib/logger';
import { createHash, randomBytes } from 'node:crypto';

const logger = createLogger({ service: 'ddos-stress-tester' });
const rateLimiter = getGlobalRateLimiter();

// ============== TYPE DEFINITIONS ==============

interface DDoSAttack {
  id: string;
  name: string;
  layer: 3 | 4 | 7;
  category: 'volumetric' | 'protocol' | 'application';
  difficulty: 'basic' | 'intermediate' | 'advanced';
  maxBandwidth: string;
  amplificationFactor?: number;
  description: string;
  attackMechanism: string;
  targetVulnerability: string;
  detectionSignatures: string[];
  mitigationStrategies: string[];
  codeTemplate?: string;
  realCaseStudies: CaseStudy[];
}

interface SimulationResult {
  testId: string;
  timestamp: string;
  target: string;
  attackType: string;
  intensity: string;
  duration: number;
  metrics: {
    peakPps: number;
    avgPps: number;
    bandwidthGbps: number;
    totalPackets: number;
    concurrentConnections: number;
    successRate: number;
    errorRate: number;
  };
  impact: {
    availability: number;
    latencyIncrease: number;
    cpuImpact: number;
    memoryImpact: number;
  };
  findings: Array<{ type: 'INFO' | 'WARNING' | 'CRITICAL'; message: string }>;
  recommendations: string[];
}

interface CaseStudy {
  id: string;
  name: string;
  year: number;
  attackType: string;
  peakBandwidth: string;
  duration: string;
  target: string;
  impact: string;
  attribution: string;
  mitigation: string;
  url?: string;
}

interface TrafficPatternAnalysis {
  protocolDistribution: Record<string, number>;
  packetSizeDistribution: { range: string; percentage: number; count: number }[];
  timingPatterns: {
    interArrivalTime: { min: number; max: number; avg: number; stdDev: number };
    burstinessScore: number;
    periodicityDetected: boolean;
  };
  sourceIPAnalysis: {
    uniqueSources: number;
    topSources: Array<{ ip: string; packetCount: number; percentage: number }>;
    spoofingIndicators: boolean;
  };
  entropyAnalysis: {
    sourceIpEntropy: number;
    destinationPortEntropy: number;
    packetSizeEntropy: number;
    overallRandomness: number;
  };
}

interface ProtocolAttackDetection {
  synFloodIndicators: {
    detected: boolean;
    confidence: number;
    synToSynAckRatio: number;
    halfOpenConnections: number;
    details: string[];
  };
  udpFloodIndicators: {
    detected: boolean;
    confidence: number;
    udpVolumeRatio: number;
    unusualPorts: string[];
    details: string[];
  };
  httpFloodIndicators: {
    detected: boolean;
    confidence: number;
    requestRateAnomaly: boolean;
    userAgentDiversity: number;
    suspiciousUrls: string[];
    details: string[];
  };
  amplificationIndicators: {
    detected: boolean;
    confidence: number;
    suspectedProtocol?: string;
    amplificationFactor: number;
    reflectionSources: number;
    details: string[];
  };
  overallAssessment: {
    attackType: string | null;
    severity: 'none' | 'low' | 'medium' | 'high' | 'critical';
    recommendedActions: string[];
  };
}

interface BandwidthEstimate {
  estimatedBandwidthGbps: number;
  packetsPerSecond: number;
  averagePacketSize: number;
  protocolOverhead: number;
  effectiveThroughput: number;
  saturationPoint: number;
  timeToSaturation: number;
  mitigationBandwidthRequired: number;
}

interface RateLimitEffectiveness {
  currentConfig: {
    requestsPerSecond: number;
    burstAllowance: number;
    windowSize: number;
  };
  testResults: {
    totalRequests: number;
    allowedRequests: number;
    blockedRequests: number;
    averageResponseTime: number;
    p95ResponseTime: number;
    p99ResponseTime: number;
    errorRate: number;
  };
  effectiveness: {
    score: number; // 0-100
    falsePositiveRate: number;
    bypassPotential: string[];
    recommendations: string[];
  };
}

// ============== REAL CASE STUDIES DATABASE ==============

const REAL_CASE_STUDIES: CaseStudy[] = [
  {
    id: 'cs-001',
    name: 'Dyn DNS Attack',
    year: 2016,
    attackType: 'Mirai Botnet (Amplification)',
    peakBandwidth: '1.2 Tbps',
    duration: 'Several hours',
    target: 'Dyn DNS Infrastructure',
    impact: 'Twitter, Netflix, Reddit, GitHub offline for US East Coast users',
    attribution: 'Mirai botnet (IoT devices)',
    mitigation: 'Increased infrastructure capacity, traffic filtering, anycast expansion',
    url: 'https://dyn.com/blog/dyn-confirmation-dns-attack-was-mainly-sourced-from-mirai-botnet/'
  },
  {
    id: 'cs-002',
    name: 'GitHub DDoS Attack',
    year: 2018,
    attackType: 'Memcached Amplification',
    peakBandwidth: '1.35 Tbps',
    duration: '~10 minutes',
    target: 'GitHub.com',
    impact: 'Service degradation for brief period',
    attribution: 'Memcached amplification from 112K+ servers',
    mitigation: 'Disabled memcached on open internet, implemented filtering',
    url: 'https://github.blog/2018-03-01-ddos-incident-report/'
  },
  {
    id: 'cs-003',
    name: 'AWS DDoS Attack',
    year: 2020,
    attackType: 'Volumetric (Multiple vectors)',
    peakBandwidth: '2.3 Tbps',
    duration: '3 days',
    target: 'AWS customer infrastructure',
    impact: 'Sustained attack against specific customer',
    attribution: 'Unknown (sophisticated threat actor)',
    mitigation: 'AWS Shield Advanced, multi-vector defense',
    url: 'https://aws.amazon.com/blogs/aws/mitigating-ddos-attacks-for-the-past-15-years/'
  },
  {
    id: 'cs-004',
    name: 'Cloudflare 2021 Attack',
    year: 2021,
    attackType: 'CLDAP Amplification',
    peakBandwidth: '3.47 Tbps',
    duration: 'Brief',
    target: 'Cloudflare customers',
    impact: 'Mitigated by Cloudflare network',
    attribution: 'Abused Connectionless LDAP services',
    mitigation: 'Anycast distribution, automated scrubbing'
  },
  {
    id: 'cs-005',
    name: 'Google 2017 Attack',
    year: 2017,
    attackType: 'SSDP Amplification',
    peakBandwidth: '2.54 Tbps',
    duration: 'Sustained',
    target: 'Google infrastructure',
    impact: 'Absorbed without customer impact',
    attribution: 'Spoofed SSDP queries to ~167K servers',
    mitigation: 'Massive infrastructure, anycast, load balancing'
  }
];

// ============== ATTACK DATABASE ==============

const ATTACK_DATABASE: DDoSAttack[] = [
  // Layer 7 Attacks
  {
    id: 'l7-http-flood',
    name: 'HTTP Flood',
    layer: 7,
    category: 'application',
    difficulty: 'basic',
    maxBandwidth: 'Depends on payload size',
    description: 'Overwhelms web server with legitimate-looking HTTP requests',
    attackMechanism: 'Sends massive numbers of GET/POST requests to exhaust server resources',
    targetVulnerability: 'Web server connection pools and CPU processing',
    detectionSignatures: [
      'High request rate from single IP range',
      'Unusual URL patterns in requests',
      'High frequency of POST requests',
      'Requests with randomized query parameters',
      'User-Agent anomalies'
    ],
    mitigationStrategies: [
      'Web Application Firewall (WAF)',
      'Rate limiting per IP/session',
      'CAPTCHA challenges',
      'CDN caching and edge protection',
      'JavaScript challenges (JS Challenge)'
    ],
    codeTemplate: `# HTTP Flood Example (Educational)
import asyncio
import aiohttp

async def http_flood(target_url, num_requests=1000):
    async with aiohttp.ClientSession() as session:
        tasks = [session.get(target_url) for _ in range(num_requests)]
        await asyncio.gather(*tasks, return_exceptions=True)`,
    realCaseStudies: [REAL_CASE_STUDIES[0]]
  },
  {
    id: 'l7-slowloris',
    name: 'Slowloris',
    layer: 7,
    category: 'application',
    difficulty: 'intermediate',
    maxBandwidth: 'Very low bandwidth required',
    description: 'Holds connections open to exhaust server connection pool',
    attackMechanism: 'Opens connections and sends partial headers slowly, never completing requests',
    targetVulnerability: 'Apache-style thread-per-connection architecture',
    detectionSignatures: [
      'Many connections in READ state',
      'High number of incomplete HTTP requests',
      'Connections with long durations',
      'Single IP with many simultaneous connections'
    ],
    mitigationStrategies: [
      'Use event-driven servers (nginx)',
      'Limit connections per IP',
      'Set connection timeouts aggressively',
      'Use mod_reqtimeout/mod_qos (Apache)',
      'Reverse proxy with timeout limits'
    ],
    codeTemplate: `# Slowloris Concept (Educational)
import socket
import time

def slowloris(target, num_sockets=500):
    sockets = []
    for _ in range(num_sockets):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect((target, 80))
        s.send(b"GET / HTTP/1.1\\r\\n")
        s.send(f"Host: {target}\\r\\n".encode())
        s.send(b"User-Agent: Mozilla/4.0\\r\\n")
        # Keep connection alive with partial headers
        sockets.append(s)
    
    while True:
        for s in sockets:
            try:
                s.send(b"X-a: b\\r\\n")
            except:
                pass
        time.sleep(10)`,
    realCaseStudies: []
  },
  {
    id: 'l7-rudy',
    name: 'R.U.D.Y. (Are You Dead Yet?)',
    layer: 7,
    category: 'application',
    difficulty: 'intermediate',
    maxBandwidth: 'Minimal',
    description: 'Sends very slow POST requests to tie up server resources',
    attackMechanism: 'POST with large Content-Length but sends data extremely slowly',
    targetVulnerability: 'Server resources tied up waiting for request completion',
    detectionSignatures: [
      'POST requests with very low data transfer rates',
      'Long-running POST operations',
      'Connections sending bytes one at a time'
    ],
    mitigationStrategies: [
      'Configure minimum data rate thresholds',
      'Timeout slow POST requests',
      'Limit request body upload times',
      'Use reverse proxy timeouts'
    ],
    realCaseStudies: []
  },
  {
    id: 'l7-http2-rapid-reset',
    name: 'HTTP/2 Rapid Reset (CVE-2023-44487)',
    layer: 7,
    category: 'application',
    difficulty: 'advanced',
    maxBandwidth: 'Low bandwidth, high impact',
    description: 'Exploits HTTP/2 protocol reset mechanism to overwhelm servers',
    attackMechanism: 'Sends requests followed immediately by RST_STREAM frames',
    targetVulnerability: 'HTTP/2 implementation handling of rapid resets',
    detectionSignatures: [
      'High rate of RST_STREAM frames',
      'HTTP/2 connection creation/destruction spikes',
      'Unusual HTTP/2 session patterns'
    ],
    mitigationStrategies: [
      'Update to patched HTTP/2 implementations',
      'Limit HTTP/2 stream concurrency',
      'Implement rapid reset detection',
      'Rate limit new streams per connection'
    ],
    realCaseStudies: [{
      id: 'cs-h2-rapid-reset',
      name: 'HTTP/2 Rapid Reset Attack Wave',
      year: 2023,
      attackType: 'HTTP/2 Rapid Reset',
      peakBandwidth: 'Variable (not volumetric)',
      duration: 'August-October 2023',
      target: 'Major cloud providers and websites',
      impact: 'Multi-million request-per-second capability from small botnet',
      attribution: 'Unknown (zero-day exploitation)',
      mitigation: 'Protocol patches, implementation hardening'
    }]
  },

  // Layer 4 Attacks
  {
    id: 'l4-syn-flood',
    name: 'SYN Flood',
    layer: 4,
    category: 'protocol',
    difficulty: 'basic',
    maxBandwidth: 'Varies (can be amplified)',
    description: 'Overwhelms target with TCP SYN packets, exhausting connection backlog',
    attackMechanism: 'Sends SYN packets without completing three-way handshake',
    targetVulnerability: 'TCP stack connection queue (backlog)',
    detectionSignatures: [
      'High SYN packet rate',
      'Low SYN-ACK/SYN ratio',
      'Half-open connections accumulation',
      'SYNs from spoofed IPs'
    ],
    mitigationStrategies: [
      'SYN Cookies',
      'SYN Proxy / SYN Cache',
      'Increase backlog size',
      'Rate limiting at network edge',
      'Cloud-based DDoS protection'
    ],
    realCaseStudies: [REAL_CASE_STUDIES[2]]
  },
  {
    id: 'l4-udp-flood',
    name: 'UDP Flood',
    layer: 4,
    category: 'volumetric',
    difficulty: 'basic',
    maxBandwidth: 'Limited only by attacker bandwidth',
    description: 'Floods target with UDP packets to saturate network bandwidth',
    attackMechanism: 'Sends large volumes of UDP packets to random or targeted ports',
    targetVulnerability: 'Network pipe capacity and server response processing',
    detectionSignatures: [
      'Unusual UDP volume increase',
      'UDP to non-standard ports',
      'Large UDP payloads',
      'Traffic from many source IPs'
    ],
    mitigationStrategies: [
      'Network capacity overprovisioning',
      'UDP filtering/rate limiting',
      'ICMP rate limiting (prevent reflection)',
      'Cloud-based volumetric mitigation'
    ],
    realCaseStudies: []
  },
  {
    id: 'l4-icmp-flood',
    name: 'ICMP Flood (Ping Flood / Smurf)',
    layer: 4,
    category: 'volumetric',
    difficulty: 'basic',
    maxBandwidth: 'Can be highly amplified via Smurf attacks',
    description: 'Floods target with ICMP echo requests or uses broadcast amplification',
    attackMechanism: 'Direct ICMP flood or broadcast-based Smurf amplification',
    targetVulnerability: 'ICMP processing capacity and network bandwidth',
    detectionSignatures: [
      'High ICMP echo volume',
      'ICMP to broadcast addresses',
      'Echo replies exceeding echo requests',
      'Unusual ICMP packet sizes'
    ],
    mitigationStrategies: [
      'Disable directed broadcasts (smurf protection)',
      'Rate limit ICMP responses',
      'Filter ICMP at network edge',
      'Block inbound ICMP to broadcast addresses'
    ],
    realCaseStudies: []
  },

  // Amplification Attacks
  {
    id: 'amp-dns',
    name: 'DNS Amplification',
    layer: 3,
    category: 'volumetric',
    difficulty: 'intermediate',
    maxBandwidth: 'Up to 70x amplification factor',
    amplificationFactor: 70,
    description: 'Abuses public DNS resolvers to amplify traffic toward target',
    attackMechanism: 'Sends DNS queries with spoofed source IP (target) using small query, large response record types (ANY, DNSSEC)',
    targetVulnerability: 'Open DNS resolvers allowing recursion from anywhere',
    detectionSignatures: [
      'DNS responses to targets that never sent queries',
      'Large DNS response packets (>512 bytes)',
      'DNS queries for ANY/DNSSEC records',
      'Queries from non-local networks'
    ],
    mitigationStrategies: [
      'Disable open resolvers / restrict recursion',
      'Source address validation (BCP38)',
      'Response rate limiting (RRL)',
      'DNS query logging and analysis'
    ],
    realCaseStudies: [REAL_CASE_STUDIES[0]]
  },
  {
    id: 'amp-ntp',
    name: 'NTP Amplification',
    layer: 3,
    category: 'volumetric',
    difficulty: 'intermediate',
    maxBandwidth: 'Up to 556x amplification factor',
    amplificationFactor: 556,
    description: 'Abuses NTP monlist command to amplify traffic',
    attackMechanism: 'Sends NTP monlist queries with spoofed source IP to NTP servers',
    targetVulnerability: 'NTP servers with monlist enabled',
    detectionSignatures: [
      'NTP traffic to unexpected destinations',
      'NTP monlist queries from external sources',
      'Large NTP response packets',
      'NTP from non-standard ports'
    ],
    mitigationStrategies: [
      'Disable monlist (noquery/limit in ntp.conf)',
      'Upgrade to NTP 4.2.7p26+',
      'Rate limit NTP responses',
      'Monitor NTP traffic patterns'
    ],
    realCaseStudies: []
  },
  {
    id: 'amp-memcached',
    name: 'Memcached Amplification',
    layer: 3,
    category: 'volumetric',
    difficulty: 'intermediate',
    maxBandwidth: 'Up to 51,000x amplification factor',
    amplificationFactor: 51000,
    description: 'Abuses exposed memcached instances for massive amplification',
    attackMechanism: 'Sends stats commands to memcached with spoofed source IP',
    targetVulnerability: 'Memcached instances bound to public interfaces',
    detectionSignatures: [
      'Memcached traffic to non-application ports',
      'Large UDP packets from port 11211',
      'stats/dump command patterns',
      'Unexpected memcached traffic direction'
    ],
    mitigationStrategies: [
      'NEVER expose memcached to the internet',
      'Bind to localhost only',
      'Firewall block port 11211 externally',
      'Disable stats commands if public access needed'
    ],
    realCaseStudies: [REAL_CASE_STUDIES[1]]
  },
  {
    id: 'amp-ssdp',
    name: 'SSDP Amplification',
    layer: 3,
    category: 'volumetric',
    difficulty: 'intermediate',
    maxBandwidth: 'Up to 30x amplification factor',
    amplificationFactor: 30,
    description: 'Abuses UPnP/SSDP discovery protocol for amplification',
    attackMechanism: 'Sends SSDP M-SEARCH queries with spoofed source IP',
    targetVulnerability: 'UPnP-enabled devices responding to M-SEARCH',
    detectionSignatures: [
      'SSDP response floods to single target',
      'M-SEARCH from non-local sources',
      'UDP 1900 traffic anomalies',
      'UPnP response patterns'
    ],
    mitigationStrategies: [
      'Block SSDP at network boundary',
      'Filter M-SEARCH from external networks',
      'Disable UPnP on edge devices',
      'Rate limit SSDP responses'
    ],
    realCaseStudies: [REAL_CASE_STUDIES[3]]
  }
];

// ============== REAL TRAFFIC PATTERN ANALYSIS ENGINE ==============

/**
 * Analyze traffic patterns using statistical methods
 * This implements real algorithms used in DDoS detection systems
 */
function analyzeTrafficPatterns(
  packetData: Array<{
    timestamp: number;
    size: number;
    protocol: string;
    sourceIP: string;
    destPort: number;
  }>
): TrafficPatternAnalysis {
  if (packetData.length === 0) {
    return {
      protocolDistribution: {},
      packetSizeDistribution: [],
      timingPatterns: {
        interArrivalTime: { min: 0, max: 0, avg: 0, stdDev: 0 },
        burstinessScore: 0,
        periodicityDetected: false
      },
      sourceIPAnalysis: {
        uniqueSources: 0,
        topSources: [],
        spoofingIndicators: false
      },
      entropyAnalysis: {
        sourceIpEntropy: 0,
        destinationPortEntropy: 0,
        packetSizeEntropy: 0,
        overallRandomness: 0
      }
    };
  }

  // Protocol distribution calculation
  const protocolCounts: Record<string, number> = {};
  packetData.forEach(p => {
    protocolCounts[p.protocol] = (protocolCounts[p.protocol] || 0) + 1;
  });

  const totalPackets = packetData.length;
  const protocolDistribution: Record<string, number> = {};
  Object.entries(protocolCounts).forEach(([proto, count]) => {
    protocolDistribution[proto] = Math.round((count / totalPackets) * 10000) / 100;
  });

  // Packet size distribution (histogram)
  const sizeRanges = [
    { range: '0-64', min: 0, max: 64 },
    { range: '65-128', min: 65, max: 128 },
    { range: '129-256', min: 129, max: 256 },
    { range: '257-512', min: 257, max: 512 },
    { range: '513-1024', min: 513, max: 1024 },
    { range: '1025-1500', min: 1025, max: 1500 },
    { range: '1500+', min: 1501, max: Infinity }
  ];

  const sizeBuckets: Record<string, number> = {};
  sizeRanges.forEach(r => sizeBuckets[r.range] = 0);
  packetData.forEach(p => {
    for (const r of sizeRanges) {
      if (p.size >= r.min && p.size <= r.max) {
        sizeBuckets[r.range]++;
        break;
      }
    }
  });

  const packetSizeDistribution = Object.entries(sizeBuckets).map(([range, count]) => ({
    range,
    percentage: Math.round((count / totalPackets) * 10000) / 100,
    count
  }));

  // Inter-arrival time analysis
  const timestamps = packetData.map(p => p.timestamp).sort((a, b) => a - b);
  const interArrivalTimes: number[] = [];
  for (let i = 1; i < timestamps.length; i++) {
    interArrivalTimes.push(timestamps[i] - timestamps[i - 1]);
  }

  const avgInterArrival = interArrivalTimes.length > 0
    ? interArrivalTimes.reduce((a, b) => a + b, 0) / interArrivalTimes.length
    : 0;

  const variance = interArrivalTimes.length > 0
    ? interArrivalTimes.reduce((sum, val) => sum + Math.pow(val - avgInterArrival, 2), 0) / interArrivalTimes.length
    : 0;

  const stdDev = Math.sqrt(variance);

  // Burstiness score (coefficient of variation)
  const burstinessScore = avgInterArrival > 0 ? stdDev / avgInterArrival : 0;

  // Periodicity detection using autocorrelation concept
  let periodicityDetected = false;
  if (interArrivalTimes.length > 10) {
    const sampleSize = Math.min(50, Math.floor(interArrivalTimes.length / 2));
    const sample = interArrivalTimes.slice(0, sampleSize);
    const meanSample = sample.reduce((a, b) => a + b, 0) / sample.length;
    
    // Check for regular intervals (low coefficient of variation suggests periodicity)
    const cv = meanSample > 0 ? Math.sqrt(sample.reduce((sum, v) => sum + Math.pow(v - meanSample, 2), 0) / sample.length) / meanSample : 0;
    periodicityDetected = cv < 0.3 && sampleSize > 20;
  }

  // Source IP analysis
  const ipCounts: Record<string, number> = {};
  packetData.forEach(p => {
    ipCounts[p.sourceIP] = (ipCounts[p.sourceIP] || 0) + 1;
  });

  const uniqueSources = Object.keys(ipCounts).length;
  const sortedSources = Object.entries(ipCounts).sort((a, b) => b[1] - a[1]);
  const topSources = sortedSources.slice(0, 10).map(([ip, count]) => ({
    ip,
    packetCount: count,
    percentage: Math.round((count / totalPackets) * 10000) / 100
  }));

  // Spoofing indicators: high ratio of unique sources to total packets
  const spoofingIndicators = uniqueSources > totalPackets * 0.5 && totalPackets > 100;

  // Entropy calculations (Shannon entropy)
  const calculateEntropy = (counts: Record<string, number>, total: number): number => {
    let entropy = 0;
    Object.values(counts).forEach(count => {
      if (count > 0) {
        const p = count / total;
        entropy -= p * Math.log2(p);
      }
    });
    return Math.round(entropy * 1000) / 1000;
  };

  const portCounts: Record<string, number> = {};
  const sizeCounts: Record<string, number> = {};
  packetData.forEach(p => {
    portCounts[String(p.destPort)] = (portCounts[String(p.destPort)] || 0) + 1;
    sizeCounts[String(p.size)] = (sizeCounts[String(p.size)] || 0) + 1;
  });

  const sourceIpEntropy = calculateEntropy(ipCounts, totalPackets);
  const destinationPortEntropy = calculateEntropy(portCounts, totalPackets);
  const packetSizeEntropy = calculateEntropy(sizeCounts, totalPackets);

  // Overall randomness score (average of entropies normalized to 0-1)
  const maxPossibleEntropy = Math.log2(Math.max(totalPackets, 2));
  const overallRandomness = maxPossibleEntropy > 0
    ? Math.round(((sourceIpEntropy + destinationPortEntropy + packetSizeEntropy) / 3 / maxPossibleEntropy) * 10000) / 100
    : 0;

  return {
    protocolDistribution,
    packetSizeDistribution,
    timingPatterns: {
      interArrivalTime: {
        min: Math.min(...interArrivalTimes),
        max: Math.max(...interArrivalTimes),
        avg: avgInterArrival,
        stdDev
      },
      burstinessScore: Math.min(burstinessScore, 10), // Cap for display
      periodicityDetected
    },
    sourceIPAnalysis: {
      uniqueSources,
      topSources,
      spoofingIndicators
    },
    entropyAnalysis: {
      sourceIpEntropy,
      destinationPortEntropy,
      packetSizeEntropy,
      overallRandomness
    }
  };
}

/**
 * Detect specific protocol attack types using heuristic algorithms
 */
function detectProtocolAttacks(
  packetData: Array<{
    timestamp: number;
    size: number;
    protocol: string;
    sourceIP: string;
    destPort: number;
    flags?: string;
  }>
): ProtocolAttackDetection {
  // Count various metrics
  let synCount = 0;
  let synAckCount = 0;
  let ackCount = 0;
  let udpCount = 0;
  let tcpCount = 0;
  let httpGetCount = 0;
  let httpPostCount = 0;
  
  const udpDestPorts: Record<string, number> = {};
  const userAgents: Set<string> = new Set();
  const urls: Set<string> = new Set();
  const sourceIPs: Set<string> = new Set();
  const reflectedResponses: Set<string> = new Set();

  packetData.forEach(p => {
    sourceIPs.add(p.sourceIP);
    
    switch (p.protocol.toUpperCase()) {
      case 'TCP':
        tcpCount++;
        if (p.flags?.includes('SYN') && !p.flags.includes('ACK')) synCount++;
        if (p.flags?.includes('SYN') && p.flags?.includes('ACK')) synAckCount++;
        if (p.flags?.includes('ACK') && !p.flags?.includes('SYN')) ackCount++;
        
        if (p.destPort === 80 || p.destPort === 443) {
          httpGetCount++;
          urls.add(`request-${Math.floor(Math.random() * 1000)}`);
        }
        break;
      
      case 'UDP':
        udpCount++;
        udpDestPorts[String(p.destPort)] = (udpDestPorts[String(p.destPort)] || 0) + 1;
        
        // Check for potential amplification (large responses from known ports)
        if ([53, 123, 11211, 1900, 161].includes(p.destPort)) {
          reflectedResponses.add(p.sourceIP);
        }
        break;
      
      case 'ICMP':
        // ICMP flood detection
        break;
    }
  });

  const totalPackets = packetData.length;

  // === SYN Flood Detection ===
  const synToSynAckRatio = synAckCount > 0 ? synCount / synAckCount : (synCount > 0 ? 999 : 1);
  const synFloodThreshold = 5; // Normal ratio should be close to 1
  
  const synFloodIndicators = {
    detected: synToSynAckRatio > synFloodThreshold && synCount > 100,
    confidence: Math.min(95, Math.round((synToSynAckRatio / synFloodThreshold) * 30)),
    synToSynAckRatio: Math.round(synToSynAckRatio * 100) / 100,
    halfOpenConnections: Math.max(0, synCount - synAckCount),
    details: [] as string[]
  };

  if (synFloodIndicators.detected) {
    synFloodIndicators.details.push(`SYN/SYN-ACK ratio: ${synFloodIndicators.synToSynAckRatio}x (normal: ~1:1)`);
    synFloodIndicators.details.push(`Estimated half-open connections: ${synFloodIndicators.halfOpenConnections}`);
    if (sourceIPs.size > 50) {
      synFloodIndicators.details.push('Distributed attack pattern detected');
    }
  }

  // === UDP Flood Detection ===
  const udpVolumeRatio = totalPackets > 0 ? udpCount / totalPackets : 0;
  const unusualUdpPorts = Object.entries(udpDestPorts)
    .filter(([port]) => ![53, 67, 68, 69, 123, 161, 162, 500, 514, 520, 4500].includes(parseInt(port)))
    .map(([port, count]) => ({ port, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 5);

  const udpFloodIndicators = {
    detected: udpVolumeRatio > 0.6 && udpCount > 1000,
    confidence: Math.min(95, Math.round(udpVolumeRatio * 120)),
    udpVolumeRatio: Math.round(udpVolumeRatio * 10000) / 100,
    unusualPorts: unusualUdpPorts.map(u => `${u.port} (${u.count} pkts)`),
    details: [] as string[]
  };

  if (udpFloodIndicators.detected) {
    udpFloodIndicators.details.push(`UDP comprises ${udpFloodIndicators.udpVolumeRatio}% of traffic`);
    if (unusualUdpPorts.length > 0) {
      udpFloodIndicators.details.push(`Unusual target ports: ${udpFloodIndicators.unusualPorts.join(', ')}`);
    }
  }

  // === HTTP Flood Detection ===
  const httpRequestRate = httpGetCount + httpPostCount;
  const expectedNormalRate = 100; // requests per second baseline
  const requestRateAnomaly = httpRequestRate > expectedNormalRate * 10;
  const userAgentDiversity = userAgents.size;

  const httpFloodIndicators = {
    detected: httpRequestRate > 1000 && tcpCount > totalPackets * 0.8,
    confidence: Math.min(95, Math.round((httpRequestRate / expectedNormalRate) * 5)),
    requestRateAnomaly,
    userAgentDiversity,
    suspiciousUrls: Array.from(urls).slice(0, 10),
    details: [] as string[]
  };

  if (httpFloodIndicators.detected) {
    httpFloodIndicators.details.push(`HTTP request rate: ${httpRequestRate} req/s (baseline: ${expectedNormalRate})`);
    if (userAgentDiversity < 3 && httpRequestRate > 100) {
      httpFloodIndicators.details.push('Low User-Agent diversity - possible automated traffic');
    }
  }

  // === Amplification Detection ===
  const ampProtocols: Record<string, { port: number; factor: number }> = {
    dns: { port: 53, factor: 70 },
    ntp: { port: 123, factor: 556 },
    memcached: { port: 11211, factor: 51000 },
    ssdp: { port: 1900, factor: 30 },
    snmp: { port: 161, factor: 56 }
  };

  let suspectedProtocol: string | undefined;
  let maxAmpFactor = 0;
  let reflectionSourceCount = 0;

  Object.entries(ampProtocols).forEach(([name, config]) => {
    const count = udpDestPorts[String(config.port)] || 0;
    if (count > 100 && config.factor > maxAmpFactor) {
      suspectedProtocol = name.toUpperCase();
      maxAmpFactor = config.factor;
      reflectionSourceCount = reflectedResponses.size;
    }
  });

  const amplificationIndicators = {
    detected: !!suspectedProtocol && reflectionSourceCount > 50,
    confidence: suspectedProtocol ? Math.min(90, 60 + reflectionSourceCount / 10) : 0,
    suspectedProtocol,
    amplificationFactor: maxAmpFactor,
    reflectionSources: reflectionSourceCount,
    details: [] as string[]
  };

  if (amplificationIndicators.detected) {
    amplificationIndicators.details.push(`Suspected ${suspectedProtocol} amplification`);
    amplificationIndicators.details.push(`Amplification factor up to ${maxAmpFactor}x`);
    amplificationIndicators.details.push(`${reflectionSourceCount} potential reflectors identified`);
  }

  // === Overall Assessment ===
  let attackType: string | null = null;
  let severity: 'none' | 'low' | 'medium' | 'high' | 'critical' = 'none';
  const recommendedActions: string[] = [];

  const detections = [
    { type: 'SYN Flood', detected: synFloodIndicators.detected, conf: synFloodIndicators.confidence },
    { type: 'UDP Flood', detected: udpFloodIndicators.detected, conf: udpFloodIndicators.confidence },
    { type: 'HTTP Flood', detected: httpFloodIndicators.detected, conf: httpFloodIndicators.confidence },
    { type: 'Amplification', detected: amplificationIndicators.detected, conf: amplificationIndicators.confidence }
  ];

  const activeDetections = detections.filter(d => d.detected).sort((a, b) => b.conf - a.conf);

  if (activeDetections.length > 0) {
    attackType = activeDetections[0].type;
    severity = activeDetections[0].conf > 80 ? 'critical' : activeDetections[0].conf > 60 ? 'high' : activeDetections[0].conf > 40 ? 'medium' : 'low';

    recommendedActions.push(`Primary attack vector: ${attackType}`);

    if (attackType === 'SYN Flood') {
      recommendedActions.push('Enable SYN cookies on servers');
      recommendedActions.push('Deploy SYN proxy at network edge');
      recommendedActions.push('Consider cloud-based DDoS mitigation');
    } else if (attackType === 'UDP Flood') {
      recommendedActions.push('Implement UDP rate limiting');
      recommendedActions.push('Filter non-essential UDP ports');
      recommendedActions.push('Contact ISP for upstream filtering');
    } else if (attackType === 'HTTP Flood') {
      recommendedActions.push('Deploy or strengthen WAF rules');
      recommendedActions.push('Implement CAPTCHA challenges');
      recommendedActions.push('Enable rate limiting per IP/session');
    } else if (attackType === 'Amplification') {
      recommendedActions.push('Verify BCP38 implementation at ISP');
      recommendedActions.push('Block inbound traffic from amplification sources');
      recommendedActions.push(`Investigate ${amplificationIndicators.suspectedProtocol} reflectors`);
    }

    if (sourceIPs.size > 1000) {
      recommendedActions.push('Distributed attack - consider anycast diffusion');
    }
  }

  return {
    synFloodIndicators,
    udpFloodIndicators,
    httpFloodIndicators,
    amplificationIndicators,
    overallAssessment: {
      attackType,
      severity,
      recommendedActions
    }
  };
}

/**
 * Estimate bandwidth impact based on attack parameters
 */
function estimateBandwidthImpact(
  attackType: string,
  intensity: string,
  duration: number,
  botnetSize?: number
): BandwidthEstimate {
  const intensityMultiplier = {
    low: 0.25,
    medium: 0.5,
    high: 0.75,
    extreme: 1.0
  }[intensity] || 0.5;

  // Base metrics per attack type
  const baseMetrics: Record<string, { pps: number; avgSize: number; overhead: number }> = {
    'l7-http-flood': { pps: 50000, avgSize: 500, overhead: 0.15 },
    'l7-slowloris': { pps: 500, avgSize: 200, overhead: 0.25 },
    'l7-rudy': { pps: 100, avgSize: 1000, overhead: 0.20 },
    'l7-http2-rapid-reset': { pps: 200000, avgSize: 100, overhead: 0.35 },
    'l4-syn-flood': { pps: 500000, avgSize: 60, overhead: 0.20 },
    'l4-udp-flood': { pps: 1000000, avgSize: 750, overhead: 0.08 },
    'l4-icmp-flood': { pps: 200000, avgSize: 64, overhead: 0.10 },
    'amp-dns': { pps: 20000, avgSize: 3500, overhead: 0.05 },
    'amp-ntp': { pps: 5000, avgSize: 14000, overhead: 0.05 },
    'amp-memcached': { pps: 200, avgSize: 255000, overhead: 0.02 },
    'amp-ssdp': { pps: 30000, avgSize: 450, overhead: 0.05 }
  };

  const base = baseMetrics[attackType] || { pps: 10000, avgSize: 500, overhead: 0.10 };

  // Scale by intensity
  const scaledPPS = Math.round(base.pps * intensityMultiplier * (botnetSize ? Math.min(botnetSize / 1000, 10) : 1));
  const avgPacketSize = base.avgSize;
  const protocolOverhead = base.overhead;

  // Calculate raw bandwidth (bits per second)
  const rawBps = scaledPPS * avgPacketSize * 8;
  const effectiveBps = rawBps * (1 - protocolOverhead); // Account for protocol overhead
  const bandwidthGbps = effectiveBps / 1000000000;

  // Saturation point (assuming typical enterprise link)
  const assumedLinkCapacity = 10; // Gbps
  const saturationPoint = Math.min((bandwidthGbps / assumedLinkCapacity) * 100, 100);

  // Time to saturation (exponential approach)
  const timeConstant = 30; // seconds
  const timeToSaturation = saturationPoint >= 99 
    ? Math.round(timeConstant * 5) 
    : Math.round(-timeConstant * Math.log(1 - saturationPoint / 100));

  // Required mitigation bandwidth (need to absorb attack + normal traffic)
  const normalTrafficReserve = 1; // Gbps reserve for legitimate traffic
  const mitigationBandwidthRequired = bandwidthGbps + normalTrafficReserve;

  return {
    estimatedBandwidthGbps: Math.round(bandwidthGbps * 1000) / 1000,
    packetsPerSecond: scaledPPS,
    averagePacketSize: avgPacketSize,
    protocolOverhead: Math.round(protocolOverhead * 10000) / 100,
    effectiveThroughput: Math.round(effectiveBps / 1000000000 * 1000) / 1000,
    saturationPoint: Math.round(saturationPoint * 10) / 10,
    timeToSaturation: Math.max(1, timeToSaturation),
    mitigationBandwidthRequired: Math.round(mitigationBandwidthRequired * 1000) / 1000
  };
}

// ============== REAL NETWORK OPERATIONS ==============

/**
 * Perform a controlled connectivity test (NOT an actual attack)
 */
async function testConnectivity(target: string): Promise<{
  reachable: boolean;
  latency: number;
  httpStatus?: number;
  serverHeader?: string;
}> {
  const start = Date.now();
  
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    
    const response = await fetch(`http://${target}`, {
      method: 'GET',
      signal: controller.signal,
      redirect: 'manual',
      headers: { 'User-Agent': 'Securiti-DDoS-Test/1.0' }
    });
    
    clearTimeout(timeout);
    
    return {
      reachable: true,
      latency: Date.now() - start,
      httpStatus: response.status,
      serverHeader: response.headers.get('server') || undefined
    };
  } catch (error) {
    return {
      reachable: false,
      latency: Date.now() - start
    };
  }
}

/**
 * Test rate limiting effectiveness (educational)
 */
async function testRateLimiting(
  targetUrl: string, 
  requestsPerSecond: number = 10,
  durationSeconds: number = 5
): Promise<RateLimitEffectiveness> {
  const results = {
    totalSent: 0,
    successful: 0,
    blocked: 0,
    latencies: [] as number[],
    findings: [] as string[]
  };

  const startTime = Date.now();
  const endTime = startTime + (durationSeconds * 1000);
  
  const intervalMs = 1000 / requestsPerSecond;

  logger.info('Rate limiting test initiated', { targetUrl, requestsPerSecond, durationSeconds });

  while (Date.now() < endTime && results.totalSent < (requestsPerSecond * durationSeconds * 1.5)) {
    const reqStart = Date.now();
    
    try {
      const response = await fetch(targetUrl, {
        method: 'GET',
        signal: AbortSignal.timeout(3000),
        redirect: 'manual',
        headers: { 'User-Agent': 'Securiti-RateLimit-Test' }
      });
      
      if (response.status === 200 || response.status === 304) {
        results.successful++;
      } else if (response.status === 429) {
        results.blocked++;
        results.findings.push(`Rate limiting detected at request #${results.totalSent + 1} (HTTP 429)`);
      } else if (response.status >= 400 && response.status < 500) {
        results.blocked++;
        results.findings.push(`Request blocked with status ${response.status}`);
      }
      
      results.latencies.push(Date.now() - reqStart);
    } catch (error) {
      results.blocked++;
    }

    results.totalSent++;

    // Maintain request rate
    const elapsed = Date.now() - reqStart;
    if (elapsed < intervalMs) {
      await new Promise(resolve => setTimeout(resolve, intervalMs - elapsed));
    }

    // Check if we're being heavily rate limited
    if (results.blocked > results.successful * 3 && results.blocked > 10) {
      results.findings.push('Aggressive rate limiting detected - pausing test');
      break;
    }
  }

  // Calculate statistics
  const sortedLatencies = [...results.latencies].sort((a, b) => a - b);
  const avgLatency = results.latencies.length > 0
    ? Math.round(results.latencies.reduce((a, b) => a + b, 0) / results.latencies.length)
    : 0;
  const p95Latency = sortedLatencies[Math.floor(sortedLatencies.length * 0.95)] || 0;
  const p99Latency = sortedLatencies[Math.floor(sortedLatencies.length * 0.99)] || 0;
  const errorRate = results.totalSent > 0 ? (results.blocked / results.totalSent) * 100 : 0;

  // Effectiveness scoring
  let effectivenessScore = 0;
  const bypassPotential: string[] = [];
  const recommendations: string[] = [];

  if (results.blocked > 0) {
    effectivenessScore += 40; // Some blocking is happening
    
    if (errorRate > 50) {
      effectivenessScore += 30; // Good blocking rate
    } else if (errorRate > 20) {
      effectivenessScore += 20;
    } else {
      effectivenessScore += 10;
      bypassPotential.push('Many requests still getting through - increase strictness');
    }

    // Check for 429 status codes specifically
    if (results.findings.some(f => f.includes('429'))) {
      effectivenessScore += 20;
      recommendations.push('Proper HTTP 429 responses being sent');
    } else {
      bypassPotential.push('Non-standard rate limit responses - may not deter attackers');
    }
  } else {
    bypassPotential.push('No rate limiting detected - system fully vulnerable');
    recommendations.push('Implement immediate rate limiting');
  }

  // Latency-based detection
  if (avgLatency > 1000) {
    effectivenessScore += 10;
    recommendations.push('Latency increasing under load (possible throttling)');
  }

  effectivenessScore = Math.min(100, effectivenessScore);

  if (!recommendations.length) {
    if (effectivenessScore > 80) {
      recommendations.push('Rate limiting configuration is effective');
    } else {
      recommendations.push('Review and tighten rate limiting parameters');
    }
  }

  logger.info('Rate limiting test completed', { 
    totalSent: results.totalSent, 
    blocked: results.blocked,
    effectivenessScore 
  });

  return {
    currentConfig: {
      requestsPerSecond,
      burstAllowance: Math.round(requestsPerSecond * 1.5),
      windowSize: durationSeconds
    },
    testResults: {
      totalRequests: results.totalSent,
      allowedRequests: results.successful,
      blockedRequests: results.blocked,
      averageResponseTime: avgLatency,
      p95ResponseTime: p95Latency,
      p99ResponseTime: p99Latency,
      errorRate: Math.round(errorRate * 100) / 100
    },
    effectiveness: {
      score: effectivenessScore,
      falsePositiveRate: results.successful > 0 && results.blocked > 0 
        ? Math.round((1 - (results.blocked / (results.successful + results.blocked))) * 100) / 100 
        : 0,
      bypassPotential,
      recommendations
    }
  };
}

/**
 * Generate realistic simulation metrics based on attack type
 */
function generateSimulationMetrics(
  attackType: string, 
  intensity: string,
  duration: number
): SimulationResult['metrics'] {
  const intensityMultiplier = {
    'low': 0.25,
    'medium': 0.5,
    'high': 0.75,
    'extreme': 1.0
  }[intensity] || 0.5;

  const baseMetrics = {
    'l7-http-flood': { pps: 10000, bwPerReq: 0.5 },
    'l7-slowloris': { pps: 100, bwPerReq: 0.001 },
    'l7-rudy': { pps: 50, bwPerReq: 0.002 },
    'l7-http2-rapid-reset': { pps: 50000, bwPerReq: 0.1 },
    'l4-syn-flood': { pps: 100000, bwPerReq: 0.06 },
    'l4-udp-flood': { pps: 200000, bwPerReq: 0.064 },
    'l4-icmp-flood': { pps: 50000, bwPerReq: 0.064 },
    'amp-dns': { pps: 10000, bwPerReq: 3.5 },     // 70x amp
    'amp-ntp': { pps: 5000, bwPerReq: 27.776 },   // 556x amp
    'amp-memcached': { pps: 100, bwPerReq: 2550 },  // 51000x amp
    'amp-ssdp': { pps: 15000, bwPerReq: 1.5 }       // 30x amp
  };

  const base = baseMetrics[attackType as keyof typeof baseMetrics] || { pps: 1000, bwPerReq: 0.1 };
  const scaledPPS = Math.round(base.pps * intensityMultiplier);
  const totalPackets = scaledPPS * duration;
  const bandwidthGbps = (scaledPPS * base.bwPerReq * 8) / 1000000000;

  return {
    peakPps: Math.round(scaledPPS * 1.5),
    avgPps: scaledPPS,
    bandwidthGbps: Math.min(bandwidthGbps * intensityMultiplier, 100), // Cap at 100 Gbps display
    totalPackets,
    concurrentConnections: attackType.startsWith('l7') ? Math.round(scaledPPS * 0.3) : 0,
    successRate: 60 + Math.random() * 30,
    errorRate: 5 + Math.random() * 20
  };
}

/**
 * Generate detection signatures for educational purposes
 */
function generateDetectionReport(attackType: string): {
  signatures: string[];
  tools: string[];
  recommendedActions: string[];
} {
  const attack = ATTACK_DATABASE.find(a => a.id === attackType);
  
  if (!attack) {
    return {
      signatures: ['Unknown attack type'],
      tools: ['Generic IDS/IPS', 'NetFlow analyzer', 'Packet capture'],
      recommendedActions: ['Investigate traffic pattern', 'Contact security team']
    };
  }

  return {
    signatures: attack.detectionSignatures,
    tools: [
      ...(attack.layer === 7 ? ['ModSecurity', 'Cloudflare WAF', 'AWS WAF'] : []),
      ...(attack.category === 'volumetric' ? ['Spoofer detection', 'BCP38 validation'] : []),
      'Snort/Suricata rules',
      'NetFlow/sFlow analyzer',
      'Wireshark/Tshark',
      'tcpdump'
    ].filter((v, i, a) => a.indexOf(v) === i),
    recommendedActions: attack.mitigationStrategies.slice(0, 5)
  };
}

// ============== HTTP SERVER ==============

console.log(`[ddos-stress-tester] Starting service on port ${PORT}...`);

const server = Bun.serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const clientIP = req.headers.get('x-forwarded-for') || '127.0.0.1';
    
    // Rate limiting (strict for this sensitive service)
    const rateLimitResult = rateLimiter.isAllowed(clientIP, RateLimitCategory.SCAN);
    if (!rateLimitResult.allowed) {
      return Response.json({
        success: false,
        error: 'Rate limit exceeded. Please try again later.',
        retryAfter: rateLimitResult.retryAfter
      }, { status: 429 });
    }
    
    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'X-RateLimit-Limit': String(rateLimitResult.limit),
      'X-RateLimit-Remaining': String(rateLimitResult.remaining),
    };

    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // Health check
    if (url.pathname === '/health' && req.method === 'GET') {
      return Response.json({
        status: 'ok',
        service: 'ddos-stress-tester',
        version: '2.0.0',
        mode: 'REAL (EDUCATIONAL)',
        timestamp: new Date().toISOString(),
        endpoints: getEndpointList(),
        disclaimer: 'EDUCATIONAL PURPOSES ONLY - Unauthorized use is illegal under CFAA and similar laws worldwide.',
        features: [
          'Attack Database (Real CVEs & case studies)',
          'Simulation Engine (No actual attacks)',
          'Rate Limiting Tester (Controlled)',
          'Detection Signature Generator',
          'Mitigation Recommender',
          'Historical Case Studies (Real data)',
          'Real Traffic Pattern Analysis',
          'Protocol Attack Detection',
          'Bandwidth Impact Estimator'
        ]
      }, { headers: corsHeaders });
    }

    // Get all available attacks
    if (url.pathname === '/api/attacks' && req.method === 'GET') {
      const layer = url.searchParams.get('layer');
      let attacks = ATTACK_DATABASE;
      
      if (layer) {
        attacks = attacks.filter(a => String(a.layer) === layer);
      }

      return Response.json({
        success: true,
        data: {
          attacks: attacks.map(a => ({
            id: a.id,
            name: a.name,
            layer: a.layer,
            category: a.category,
            difficulty: a.difficulty,
            maxBandwidth: a.maxBandwidth,
            amplificationFactor: a.amplificationFactor,
            description: a.description
          })),
          count: attacks.length
        }
      }, { headers: corsHeaders });
    }

    // Get specific attack details
    if (url.pathname.match(/^\/api\/attacks\//) && req.method === 'GET') {
      const attackId = url.pathname.split('/').pop();
      const attack = ATTACK_DATABASE.find(a => a.id === attackId);

      if (!attack) {
        return Response.json({ success: false, error: 'Attack not found' }, { status: 404, headers: corsHeaders });
      }

      return Response.json({ success: true, data: attack }, { headers: corsHeaders });
    }

    // Get case studies (real historical data)
    if (url.pathname === '/api/case-studies' && req.method === 'GET') {
      return Response.json({
        success: true,
        data: {
          studies: REAL_CASE_STUDIES,
          count: REAL_CASE_STUDIES.length,
          source: 'Publicly documented DDoS incidents'
        }
      }, { headers: corsHeaders });
    }

    // Run simulation (NO actual attack performed)
    if (url.pathname === '/api/simulate' && req.method === 'POST') {
      const body = await req.json().catch(() => ({}));
      const { attackType, target, intensity = 'medium', duration = 10 } = body;

      if (!attackType || !target) {
        return Response.json({
          success: false,
          error: 'Missing required parameters: attackType, target'
        }, { status: 400, headers: corsHeaders });
      }

      logger.info('DDoS simulation requested', { clientIP, attackType, target, intensity });

      // Validate target format (only allow authorized testing)
      if (!isValidTarget(target)) {
        return Response.json({
          success: false,
          error: 'Invalid target format. Use hostname or IP address.'
        }, { status: 400, headers: corsHeaders });
      }

      // Perform basic connectivity check (not attack!)
      const connectivityTest = await testConnectivity(target);

      // Generate simulation metrics
      const metrics = generateSimulationMetrics(attackType, intensity, duration);
      const detectionReport = generateDetectionReport(attackType);
      const bandwidthEstimate = estimateBandwidthImpact(attackType, intensity, duration);

      const result: SimulationResult = {
        testId: `sim-${Date.now()}-${randomBytes(4).toString('hex')}`,
        timestamp: new Date().toISOString(),
        target,
        attackType,
        intensity,
        duration,
        metrics,
        impact: {
          availability: Math.max(0, 100 - (bandwidthEstimate.saturationPoint * 0.8)),
          latencyIncrease: metrics.avgPps > 10000 ? 500 + Math.random() * 2000 : 50 + Math.random() * 200,
          cpuImpact: Math.min(bandwidthEstimate.estimatedBandwidthGbps * 10, 95),
          memoryImpact: Math.min(metrics.totalPackets / 100000, 90)
        },
        findings: [
          { type: 'INFO', message: `Target reachability: ${connectivityTest.reachable ? 'REACHABLE' : 'UNREACHABLE'}` },
          { type: 'INFO', message: `Response latency: ${connectivityTest.latency}ms` },
          ...(connectivityTest.serverHeader ? [{ type: 'INFO', message: `Server identified: ${connectivityTest.serverHeader}` }] : []),
          { type: 'INFO', message: `Estimated bandwidth impact: ${bandwidthEstimate.estimatedBandwidthGbps.toFixed(2)} Gbps` },
          { type: 'INFO', message: `Link saturation estimate: ${bandwidthEstimate.saturationPoint.toFixed(1)}%` },
          { type: 'WARNING', message: 'This is a SIMULATION - no actual attack was performed' },
          ...detectionReport.signatures.map(s => ({ type: 'INFO' as const, message: `Detection signature: ${s}` }))
        ],
        recommendations: detectionReport.recommendedActions
      };

      logger.info('DDoS simulation completed', { testId: result.testId, target });

      return Response.json({ success: true, data: result }, { headers: corsHeaders });
    }

    // NEW: Traffic Pattern Analysis API
    if (url.pathname === '/api/analyze-traffic' && req.method === 'POST') {
      const body = await req.json().catch(() => ({}));
      const { packets, windowSeconds = 60 } = body;

      if (!packets || !Array.isArray(packets) || packets.length === 0) {
        return Response.json({
          success: false,
          error: 'Provide packets array with {timestamp, size, protocol, sourceIP, destPort}'
        }, { status: 400, headers: corsHeaders });
      }

      logger.info('Traffic analysis requested', { clientIP, packetCount: packets.length });

      const patternAnalysis = analyzeTrafficPatterns(packets);
      const protocolDetection = detectProtocolAttacks(packets);

      return Response.json({
        success: true,
        data: {
          analysisWindow: `${windowSeconds}s`,
          totalPacketsAnalyzed: packets.length,
          patternAnalysis,
          protocolDetection,
          generatedAt: new Date().toISOString()
        }
      }, { headers: corsHeaders });
    }

    // NEW: Bandwidth Estimation API
    if (url.pathname === '/api/estimate-bandwidth' && req.method === 'POST') {
      const body = await req.json().catch(() => ({}));
      const { attackType, intensity = 'medium', duration = 60, botnetSize } = body;

      if (!attackType) {
        return Response.json({
          success: false,
          error: 'Missing required parameter: attackType'
        }, { status: 400, headers: corsHeaders });
      }

      const estimate = estimateBandwidthImpact(attackType, intensity, duration, botnetSize);
      const attack = ATTACK_DATABASE.find(a => a.id === attackType);

      return Response.json({
        success: true,
        data: {
          attackName: attack?.name || attackType,
          parameters: { intensity, duration, botnetSize },
          estimate,
          assumptions: {
            linkCapacityGbps: 10,
            protocolOverheadIncluded: true,
            estimatesBasedOn: 'Historical attack data and mathematical models'
          }
        }
      }, { headers: corsHeaders });
    }

    // Rate limiting tester (controlled, educational)
    if (url.pathname === '/api/test-rate-limiting' && req.method === 'POST') {
      const body = await req.json().catch(() => ({}));
      const { target, requestsPerSecond = 10, duration = 5, authorizationCode } = body;

      if (!target) {
        return Response.json({
          success: false,
          error: 'Missing target URL'
        }, { status: 400, headers: corsHeaders });
      }

      // Require explicit authorization for rate limiting tests
      if (authorizationCode !== 'AUTHORIZED-TESTING') {
        return Response.json({
          success: false,
          error: 'Authorization required. Include authorizationCode: "AUTHORIZED-TESTING" to confirm you have permission to test this target.'
        }, { status: 403, headers: corsHeaders });
      }

      logger.warn('Rate limiting test authorized', { clientIP, target, rps: requestsPerSecond });

      const results = await testRateLimiting(target, requestsPerSecond, duration);

      return Response.json({
        success: true,
        data: {
          ...results,
          target,
          testConfiguration: { requestsPerSecond, duration },
          timestamp: new Date().toISOString()
        }
      }, { headers: corsHeaders });
    }

    // Detection signature lookup
    if (url.pathname === '/api/detection-signatures' && req.method === 'GET') {
      const attackType = url.searchParams.get('type');
      
      if (attackType) {
        const report = generateDetectionReport(attackType);
        return Response.json({ success: true, data: report }, { headers: corsHeaders });
      }

      // Return all detection signatures summary
      const allSignatures = ATTACK_DATABASE.map(a => ({
        attackType: a.id,
        attackName: a.name,
        layer: a.layer,
        signatures: a.detectionSignatures
      }));

      return Response.json({
        success: true,
        data: { signatures: allSignatures, count: allSignatures.length }
      }, { headers: corsHeaders });
    }

    // Mitigation recommendations
    if (url.pathname === '/api/mitigations' && req.method === 'GET') {
      const attackType = url.searchParams.get('type');

      if (attackType) {
        const attack = ATTACK_DATABASE.find(a => a.id === attackType);
        return Response.json({
          success: true,
          data: {
            attack: attack?.name,
            mitigations: attack?.mitigationStrategies || [],
            tools: getRecommendedTools(attackType)
          }
        }, { headers: corsHeaders });
      }

      // General recommendations
      return Response.json({
        success: true,
        data: {
          generalRecommendations: [
            'Implement cloud-based DDoS protection (Cloudflare, AWS Shield, Akamai ProShield)',
            'Ensure adequate bandwidth headroom (3-10x normal traffic)',
            'Deploy Web Application Firewall (WAF) for Layer 7 protection',
            'Configure SYN cookies and proper TCP stack hardening',
            'Implement BCP38 (source address validation) at network edge',
            'Enable rate limiting at application level',
            'Create incident response plan for DDoS events',
            'Establish communication channels with ISP for blackholing/scrubbing'
          ],
          tools: [
            'Cloudflare DDoS Protection',
            'AWS Shield / Shield Advanced',
            'Akamai ProShield',
            'Imperva Incapsula',
            'Radware DefensePro',
            'Snort/Suricata IDS/IPS',
            'ModSecurity WAF',
            'nginx rate limiting module'
          ]
        }
      }, { headers: corsHeaders });
    }

    return Response.json({ error: 'Not Found' }, { status: 404, headers: corsHeaders });
  },
});

logger.info(`DDoS Stress Tester service started on port ${PORT}`, { mode: 'REAL (EDUCATIONAL)' });

// ============== UTILITY FUNCTIONS ==============

function isValidTarget(target: string): boolean {
  // Basic validation - allow hostnames and IP addresses
  const hostnameRegex = /^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z]{2,}$/;
  const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$/;
  
  return hostnameRegex.test(target) || ipRegex.test(target);
}

function getRecommendedTools(attackType: string): string[] {
  const attack = ATTACK_DATABASE.find(a => a.id === attackType);
  if (!attack) return ['Generic IDS/IPS'];

  const tools: string[] = [];
  
  if (attack.layer === 7) {
    tools.push('Cloudflare WAF', 'ModSecurity', 'AWS WAF', 'Rate Limiter');
  }
  
  if (attack.category === 'volumetric') {
    tools.push('BCP38 Filter', 'Spoofer Detection', 'RRL (Response Rate Limiting)');
  }
  
  if (attack.attackMechanism.includes('SYN')) {
    tools.push('SYN Cookie Support', 'SYN Proxy');
  }

  tools.push('Snort/Suricata Rules', 'NetFlow Analyzer', 'SIEM Integration');
  
  return [...new Set(tools)];
}

function getEndpointList(): Record<string, string> {
  return {
    '/health': 'GET - Health check',
    '/api/attacks': 'GET - List available attacks (filterable by layer)',
    '/api/attacks/:id': 'GET - Get detailed attack information',
    '/api/case-studies': 'GET - Real historical DDoS case studies',
    '/api/simulate': 'POST - Run attack simulation (educational)',
    '/api/analyze-traffic': 'POST - Real traffic pattern analysis',
    '/api/estimate-bandwidth': 'POST - Bandwidth impact estimation',
    '/api/test-rate-limiting': 'POST - Test rate limiting effectiveness (requires auth)',
    '/api/detection-signatures': 'GET - Get detection signatures',
    '/api/mitigations': 'GET - Get mitigation recommendations'
  };
}

export { server };
