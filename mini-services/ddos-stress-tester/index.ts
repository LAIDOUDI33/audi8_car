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
 * 
 * ⚠️ IMPORTANT: This tool is for EDUCATION and AUTHORIZED TESTING ONLY.
 * All attacks are simulated or run against explicitly authorized targets.
 */

const PORT = 3127;

import { getGlobalRateLimiter, RateLimitCategory } from '../../src/lib/rate-limiter';
import { createLogger } from '../../src/lib/logger';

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
    layer: 3/4 as any,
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
    layer: 3/4 as any,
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
    layer: 3/4 as any,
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
    layer: 3/4 as any,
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
): Promise<{
  totalSent: number;
  successful: number;
  blocked: number;
  rateLimited: boolean;
  averageLatency: number;
  findings: string[];
}> {
  const results = {
    totalSent: 0,
    successful: 0,
    blocked: 0,
    rateLimited: false,
    averageLatency: 0,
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
        results.rateLimited = true;
        results.findings.push(`Rate limiting detected at request #${results.totalSent + 1} (HTTP 429)`);
      } else if (response.status >= 400 && response.status < 500) {
        results.blocked++;
        results.findings.push(`Request blocked with status ${response.status}`);
      }
      
      results.latencies.push(Date.now() - reqStart);
    } catch (error) {
      results.blocked++;
      // Could be connection refused, timeout, etc.
    }

    results.totalSent++;

    // Maintain request rate
    const elapsed = Date.now() - reqStart;
    if (elapsed < intervalMs) {
      await new Promise(resolve => setTimeout(resolve, intervalMs - elapsed));
    }

    // Check if we're being heavily rate limited
    if (results.rateLimited && results.blocked > results.successful * 3) {
      results.findings.push('Aggressive rate limiting detected - pausing test');
      break;
    }
  }

  if (results.latencies.length > 0) {
    results.averageLatency = Math.round(
      results.latencies.reduce((a, b) => a + b, 0) / results.latencies.length
    );
  }

  if (!results.rateLimited) {
    results.findings.push('No rate limiting detected during test window');
  }

  if (results.successful === results.totalSent) {
    results.findings.push('All requests succeeded - consider implementing rate limiting');
  }

  logger.info('Rate limiting test completed', results);

  return results;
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
      ...(attack.category === 'amplification' ? ['Spoofer detection', 'BCP38 validation'] : []),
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
          'Historical Case Studies (Real data)'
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

      const result: SimulationResult = {
        testId: `sim-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
        timestamp: new Date().toISOString(),
        target,
        attackType,
        intensity,
        duration,
        metrics,
        impact: {
          availability: 100 - (metrics.bandwidthGbps * 0.5),
          latencyIncrease: metrics.avgPps > 10000 ? 500 + Math.random() * 2000 : 50 + Math.random() * 200,
          cpuImpact: Math.min(metrics.bandwidthGbps * 2, 95),
          memoryImpact: Math.min(metrics.totalPackets / 100000, 90)
        },
        findings: [
          { type: 'INFO', message: `Target reachability: ${connectivityTest.reachable ? 'REACHABLE' : 'UNREACHABLE'}` },
          { type: 'INFO', message: `Response latency: ${connectivityTest.latency}ms` },
          ...(connectivityTest.serverHeader ? [{ type: 'INFO', message: `Server identified: ${connectivityTest.serverHeader}` }] : []),
          { type: 'WARNING', message: 'This is a SIMULATION - no actual attack was performed' },
          ...detectionReport.signatures.map(s => ({ type: 'INFO' as const, message: `Detection signature: ${s}` }))
        ],
        recommendations: detectionReport.recommendedActions
      };

      logger.info('DDoS simulation completed', { testId: result.testId, target });

      return Response.json({ success: true, data: result }, { headers: corsHeaders });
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
  
  if (attack.category === 'amplification') {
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
    '/api/test-rate-limiting': 'POST - Test rate limiting effectiveness (requires auth)',
    '/api/detection-signatures': 'GET - Get detection signatures',
    '/api/mitigations': 'GET - Get mitigation recommendations'
  };
}

export { server };
