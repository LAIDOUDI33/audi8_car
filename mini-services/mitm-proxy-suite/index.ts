/**
 * SECURITI MITM Proxy Suite
 * Port: 3126
 * Purpose: Simulate Man-in-the-Middle attacks for network security testing
 */

const PORT = 3126;

interface MITMAttack {
  id: string;
  name: string;
  category: 'arp' | 'dns' | 'ssl' | 'http' | 'proxy' | 'application';
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  impact: 'informational' | 'low' | 'medium' | 'high' | 'critical';
  detectability: 'easy' | 'medium' | 'hard';
  description: string;
  prerequisites: string[];
  attackFlow: string[];
  codeExample: string;
  detectionMethods: string[];
  prevention: string[];
  toolsUsed: string[];
}

const mitmAttacks: MITMAttack[] = [
  // ARP SPOOFING
  {
    id: 'arp-cache-poisoning',
    name: 'ARP Cache Poisoning',
    category: 'arp',
    difficulty: 'easy',
    impact: 'high',
    detectability: 'medium',
    description: 'Poison ARP cache to intercept traffic between two hosts',
    prerequisites: ['Access to local network', 'Same subnet as targets'],
    attackFlow: ['Identify target IPs', 'Enable IP forwarding', 'Send spoofed ARP replies', 'Intercept traffic', 'Forward/modify packets'],
    codeExample: `# Using arpspool
arpspoof -i eth0 -t 192.168.1.100 192.168.1.1
# Or using bettercap
bettercap -T {target.ip} --arp-poison on`,
    detectionMethods: ['ARP table monitoring', 'Static ARP entries', 'Network anomaly detection'],
    prevention: ['Dynamic ARP Inspection (DAI)', 'Static ARP for critical hosts', 'Port security'],
    toolsUsed: ['arpspoof', 'bettercap', 'Cain & Abel', 'Ettercap']
  },
  {
    id: 'arp-flooding',
    name: 'ARP Flooding',
    category: 'arp',
    difficulty: 'easy',
    impact: 'medium',
    detectability: 'easy',
    description: 'Flood switch MAC table to cause fail-open state',
    prerequisites: ['Physical access or compromised host on network'],
    attackFlow: ['Generate random MAC addresses', 'Send ARP packets with fake MACs', 'Fill switch CAM table', 'Switch enters hub mode', 'Capture all traffic'],
    codeExample: `# Using macof (part of dsniff)
macof -i eth0
# Or using bettercap
bettercap --spoofer arp flood`,
    detectionMethods: ['MAC address count monitoring', 'Unusual broadcast traffic', 'Switch port utilization'],
    prevention: ['Port security (MAC limiting)', 'DHCP snooping', 'Dynamic ARP inspection'],
    toolsUsed: ['macof', 'bettercap', 'Yersinia']
  },

  // DNS ATTACKS
  {
    id: 'dns-spoofing',
    name: 'DNS Spoofing',
    category: 'dns',
    difficulty: 'easy',
    impact: 'critical',
    detectability: 'hard',
    description: 'Return malicious IP addresses for DNS queries',
    prerequisites: ['MITM position or DNS server access', 'DNS query visibility'],
    attackFlow: ['Position as MITM', 'Intercept DNS queries', 'Return attacker-controlled IP', 'Victim connects to evil server'],
    codeExample: `# Using dnsspoof
dnsspoof -i eth0 -f targets.txt
# Config file format:
# *.google.com 192.168.1.100
# *.bank.com 192.168.1.100`,
    detectionMethods: ['DNSSEC validation', 'DNS logging analysis', 'Certificate pinning'],
    prevention: ['DNSSEC', 'DoH/DoT encryption', 'Certificate transparency'],
    toolsUsed: ['dnsspoof', 'Ettercap', 'bettercap']
  },
  {
    id: 'dns-amplification',
    name: 'DNS Amplification DDoS',
    category: 'dns',
    difficulty: 'medium',
    impact: 'critical',
    detectability: 'medium',
    description: 'Use open DNS resolvers to amplify DDoS attacks',
    prerequisites: ['List of open DNS resolvers', 'Spoofed source IP capability'],
    attackFlow: ['Find open DNS resolvers', 'Create DNS queries with large response', 'Spoof source IP to victim', 'Flood victim with amplified responses'],
    codeExample: `# Using dnsamplify
dnsamplify --target VICTIM_IP --port 53 --amplifier-file resolvers.txt
# Query type: ANY, response size: ~4KB
# Amplification factor: ~50-70x`,
    detectionMethods: ['Unusual DNS traffic patterns', 'Source IP verification (BCP38)', 'Traffic volume analysis'],
    prevention: ['BCP38 filtering (source IP validation)', 'Rate limit DNS responses', 'Disable recursion for external clients'],
    toolsUsed: ['dnsamplify', 'DNSSec', 'custom scripts']
  },
  {
    id: 'nxdomain-attack',
    name: 'NXDOMAIN Flood Attack',
    category: 'dns',
    difficulty: 'medium',
    impact: 'high',
    detectability: 'medium',
    description: 'Flood DNS resolver with random subdomain queries',
    prerequisites: ['Controlled domain', 'Ability to generate many subdomains'],
    attackFlow: ['Control domain zone', 'Generate thousands of random subdomain queries', 'Target specific resolver', 'Overload resolver cache'],
    codeExample: `# Random subdomain generator
for i in $(seq 1 10000); do
  dig $RANDOM.random.mydomain.com @TARGET_DNS
done`,
    detectionMethods: ['Query rate monitoring', 'NXDOMAIN ratio alerts', 'Response code analysis'],
    prevention: ['RRL (Response Rate Limiting)', 'Query rate limiting', 'Cache locking for NXDOMAIN'],
    toolsUsed: ['dnsperf', 'custom scripts', 'hping3']
  },

  // SSL/TLS ATTACKS
  {
    id: 'ssl-stripping',
    name: 'SSL Stripping',
    category: 'ssl',
    difficulty: 'easy',
    impact: 'critical',
    detectability: 'medium',
    description: 'Downgrade HTTPS connections to HTTP for interception',
    prerequisites: ['MITM position', 'SSLstrip tool'],
    attackFlow: ['Achieve MITM position', 'Run SSLstrip', 'Redirect HTTPS → HTTP', 'Capture credentials in cleartext'],
    codeExample: `# Using sslstrip
sslstrip -l 8080
# With iptables redirect:
iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080`,
    detectionMethods: ['HSTS headers', 'HTTPS-only warnings', 'Certificate errors'],
    prevention: ['HSTS (HTTP Strict Transport Security)', 'HSTS preloading', 'Browser HTTPS-first mode'],
    toolsUsed: ['sslstrip', 'bettercap', 'mitmproxy']
  },
  {
    id: 'ssl-renegotiation',
    name: 'SSL Renegotiation Attack',
    category: 'ssl',
    difficulty: 'hard',
    impact: 'high',
    detectability: 'hard',
    description: 'Exploit TLS renegotiation to inject requests',
    prerequisites: ['Vulnerable server configuration', 'MITM position'],
    attackFlow: ['Connect to target server', 'Initiate renegotiation', 'Inject malicious request before renegotiation completes', 'Server processes injected request in authenticated context'],
    codeExample: `# Using thc-ssl-dos (can test)
thc-ssl-dos TARGET_IP 443
# For injection testing, use custom tool that exploits insecure renegotiation`,
    detectionMethods: ['TLS version negotiation logging', 'Renegotiation request counting', 'Secure renegotiation indication (SRI)'],
    prevention: ['Disable insecure renegotiation', 'Use TLS 1.2+ only', 'Patch servers against CVE-2009-3555'],
    toolsUsed: ['thc-ssl-dos', 'custom exploit code']
  },
  {
    id: 'crime-breach',
    name: 'CRIME/BREACH Compression Attack',
    category: 'ssl',
    difficulty: 'hard',
    impact: 'high',
    detectability: 'hard',
    description: 'Extract secrets from compressed HTTPS traffic via side-channel',
    prerequisites: ['MITM position', 'TLS compression enabled', 'Ability to inject content'],
    attackFlow: ['Position as MITM', 'Observe encrypted traffic size', 'Inject known content near secret', 'Measure compression differences', 'Determine secret byte by byte'],
    codeExample: `# Testing with CRIME tool
# Requires precise timing and size measurement
# Tool: crime-poc (Proof of Concept)`,
    detectionMethods: ['Compression ratio analysis', 'Request pattern detection', 'Statistical analysis of response sizes'],
    prevention: ['Disable TLS compression (modern browsers do this)', 'Use constant-time comparison for secrets', 'Add random padding'],
    toolsUsed: ['crime-poc', 'BREACH tool', 'custom scripts']
  },

  // HTTP-LEVEL ATTACKS
  {
    id: 'session-hijacking',
    name: 'Session Hijacking',
    category: 'http',
    difficulty: 'medium',
    impact: 'critical',
    detectability: 'medium',
    description: 'Steal session cookies to impersonate authenticated users',
    prerequisites: ['Network access or XSS vulnerability', 'Session cookie visibility'],
    attackFlow: ['Capture session cookie (network/XSS)', 'Inject stolen cookie into browser', 'Access authenticated session as victim'],
    codeExample: `# Network capture approach
# Use Wireshark/tcpdump to capture cookies:
tcpdump -i eth0 -A'src host victim and dst port 80' | grep Cookie
# Or use Ferret/Hamster for sidejacking`,
    detectionMethods: ['Cookie secure flag', 'HttpOnly flag', 'SameSite attribute', 'TLS enforcement'],
    prevention: ['Secure flag on session cookies', 'HttpOnly to prevent JS access', 'SameSite=Strict/Lax', 'Short session timeouts', 'Bind session to IP/User-Agent'],
    toolsUsed: ['Wireshark', 'Ferret', 'Hamster', 'Firesheep']
  },
  {
    id: 'response-injection',
    name: 'HTTP Response Injection',
    category: 'http',
    difficulty: 'medium',
    impact: 'high',
    detectability: 'medium',
    description: 'Inject malicious content into HTTP responses',
    prerequisites: ['MITM position', 'Ability to modify responses'],
    attackFlow: ['Intercept HTTP response', 'Parse HTML content', 'Inject malicious script/link', 'Forward modified response to victim'],
    codeExample: `# Using mitmproxy with injection script
from mitmproxy import http

class Injector:
    def response(self, flow: http.HTTPFlow):
        if b"</html>" in flow.response.content:
            flow.response.content = flow.response.content.replace(
                b"</html>",
                b"<script>steal_cookies()</script></html>"
            )`,
    detectionMethods: ['Content integrity verification', 'Subresource Integrity (SRI)', 'CSP violation detection'],
    prevention: ['HTTPS everywhere', 'Content Security Policy (CSP)', 'Subresource Integrity hashes', 'HSTS'],
    toolsUsed: ['mitmproxy', 'Burp Suite', 'Charles Proxy']
  },
  {
    id: 'clickjacking-injection',
    name: 'Clickjacking Injection via MITM',
    category: 'http',
    difficulty: 'medium',
    impact: 'medium',
    detectability: 'hard',
    description: 'Inject invisible frames to hijack clicks',
    prerequisites: ['MITM position', 'Victim visits unencrypted pages'],
    attackFlow: ['Intercept page response', 'Inject hidden iframe overlay', 'Position iframe over legitimate buttons', 'Victim "clicks" button but activates hidden frame'],
    codeExample: `<style>
#hidden_frame{position:absolute;top:0;left:0;opacity:0;filter:alpha(opacity=0);width:300px;height:200px;z-index:999}
</style>
<iframe id="hidden_frame" src="evil.com/clickjack"></iframe>`,
    detectionMethods: ['X-Frame-Options header check', 'Frame embedding detection', 'Visual anomaly detection'],
    prevention: ['X-Frame-Options: DENY/SAMEORIGIN', 'Content-Security-Policy: frame-ancestors', 'Frame busting JavaScript'],
    toolsUsed: ['mitmproxy', 'Burp Suite', 'clickjacking-tool']
  },

  // PROXY-BASED
  {
    id: 'transparent-proxy',
    name: 'Transparent Proxy Setup',
    category: 'proxy',
    difficulty: 'medium',
    impact: 'high',
    detectability: 'medium',
    description: 'Force all traffic through attacker-controlled proxy',
    prerequisites: ['Network control (router access, DHCP control, or ARP spoofing)'],
    attackFlow: ['Gain network position', 'Set up transparent proxy', 'Redirect victim traffic through proxy', 'Log/modify all proxied traffic'],
    codeExample: `# Squid transparent proxy config
http_port 3128 transparent
acl localnet src 192.168.1.0/24
http_access allow localnet

# iptables redirect
iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 80 -j REDIRECT --to-port 3128`,
    detectionMethods: ['Proxy detection headers', 'IP geolocation mismatch', 'Latency analysis'],
    prevention: ['Encrypted DNS (DoH/DoT)', 'VPN usage', 'Certificate pinning'],
    toolsUsed: ['Squid', 'mitmproxy', 'Burp Suite', 'Charles Proxy']
  },
  {
    id: 'websocket-intercept',
    name: 'WebSocket Interception',
    category: 'proxy',
    difficulty: 'hard',
    impact: 'medium',
    detectability: 'hard',
    description: 'Intercept and modify WebSocket communications',
    prerequisites: ['MITM proxy supporting WebSockets', 'WebSocket traffic visibility'],
    attackFlow: ['Set up MITM proxy', 'Handle WebSocket upgrade requests', 'Intercept WS frames', 'Modify frame content', 'Forward modified frames'],
    codeExample: `# mitmproxy WebSocket interception
# Automatically handles WS upgrade
# Can modify individual frames:

def websocket_message(flow):
    # Modify message content
    if flow.websocket.message_text:
        flow.websocket.message_text = modify(flow.websocket.message_text)`,
    detectionMethods: ['WSS (WebSocket Secure) enforcement', 'Message integrity checks', 'Origin header validation'],
    prevention: ['Always use WSS (wss://)', 'Validate Origin header', 'Server-side message validation'],
    toolsUsed: ['mitmproxy', 'Burp Suite Professional']
  }
];

// Captured data simulation
let capturedSessions: any[] = [];

const server = Bun.serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Content-Type': 'application/json'
    };
    
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders });
    
    try {
      if (path === '/health' || path === '/') {
        return Response.json({
          status: 'ok',
          service: 'SECURITI MITM Proxy Suite',
          version: '1.0.0',
          port: PORT,
          totalAttacks: mitmAttacks.length,
          categories: ['arp', 'dns', 'ssl', 'http', 'proxy', 'application']
        }, { headers: corsHeaders });
      }
      
      // List all attacks
      if (path === '/api/attacks') {
        const cat = url.searchParams.get('category');
        let filtered = [...mitmAttacks];
        if (cat) filtered = filtered.filter(a => a.category === cat);
        
        return Response.json({
          total: filtered.length,
          attacks: filtered.map(a => ({
            id: a.id,
            name: a.name,
            category: a.category,
            difficulty: a.difficulty,
            impact: a.impact,
            detectability: a.detectability
          }))
        }, { headers: corsHeaders });
      }
      
      // Get specific attack details
      if (path.startsWith('/api/attacks/') && req.method === 'GET') {
        const id = path.split('/')[3];
        const attack = mitmAttacks.find(a => a.id === id);
        if (!attack) return Response.json({ error: 'Attack not found' }, { status: 404, headers: corsHeaders });
        return Response.json(attack, { headers: corsHeaders });
      }
      
      // Simulate MITM attack scenario
      if (path === '/api/simulate' && req.method === 'POST') {
        const body = await req.json();
        const { attackId, targetConfig } = body;
        
        const attack = mitmAttacks.find(a => a.id === attackId);
        if (!attack) return Response.json({ error: 'Invalid attack ID' }, { status: 400, headers: corsHeaders });
        
        const simulationResult = {
          attackId: attack.id,
          attackName: attack.name,
          simulatedAt: new Date().toISOString(),
          target: targetConfig?.target || 'simulated-target.local',
          successProbability: attack.detectability === 'easy' ? 90 : 
                             attack.detectability === 'medium' ? 70 :
                             attack.detectability === 'hard' ? 45 : 25,
          stepsExecuted: attack.attackFlow.map((step, i) => ({
            step: i + 1,
            action: step,
            status: 'completed',
            timestamp: new Date(Date.now() + i * 1000).toISOString()
          })),
          findings: {
            vulnerabilitiesFound: [`${attack.category.toUpperCase()}_VULNERABILITY`],
            dataExposed: attack.impact === 'critical' ? ['credentials', 'session_tokens', 'sensitive_data'] :
                          attack.impact === 'high' ? ['session_data', 'cookies'] :
                          ['partial_information'],
            recommendations: attack.prevention.slice(0, 3)
          },
          note: 'This is a SIMULATION - no actual attack was performed'
        };
        
        return Response.json({
          success: true,
          ...simulationResult
        }, { headers: corsHeaders });
      }
      
      // Start packet capture simulation
      if (path === '/api/capture/start' && req.method === 'POST') {
        const captureId = `CAP-${Date.now()}`;
        return Response.json({
          success: true,
          captureId,
          message: 'Packet capture started (simulation)',
          interface: 'eth0 (simulated)',
          filter: 'tcp or udp',
          status: 'capturing',
          note: 'In production, this would start tcpdump/Wireshark capture'
        }, { headers: corsHeaders });
      }
      
      // Stop capture and get sessions
      if (path === '/api/capture/stop' && req.method === 'POST') {
        return Response.json({
          success: true,
          message: 'Capture stopped',
          sessionsAnalyzed: Math.floor(Math.random() * 20) + 5,
          credentialsFound: Math.floor(Math.random() * 5),
          sessions: capturedSessions.slice(-10).map(s => ({
            sessionId: s.sessionId,
            sourceIP: s.sourceIP,
            destIP: s.destIP,
            protocol: s.protocol,
            hasCredentials: !!s.credentials
          }))
        }, { headers: corsHeaders });
      }
      
      // Get captured sessions
      if (path === '/api/capture/sessions') {
        return Response.json({
          totalSessions: capturedSessions.length,
          sessions: capturedSessions.map(s => ({
            sessionId: s.sessionId,
            sourceIP: s.sourceIP,
            targetHost: s.targetHost,
            protocol: s.protocol,
            duration: s.duration,
            dataTypes: s.dataTypes || []
          }))
        }, { headers: corsHeaders });
      }
      
      // Extracted credentials
      if (path === '/api/capture/credentials') {
        const creds = capturedSessions.filter(s => s.credentials).map(s => s.credentials);
        return Response.json({
          totalCredentials: creds.length,
          credentials: creds.map(c => ({
            type: c.type,
            username: c.username ? '***masked***' : null,
            domain: c.domain,
            capturedFrom: c.capturedFrom,
            riskLevel: c.type === 'password' ? 'HIGH' : 'MEDIUM'
          }))
        }, { headers: corsHeaders });
      }
      
      // Configure injection
      if (path === '/api/inject' && req.method === 'POST') {
        const body = await req.json();
        const { targetType, injectionCode, matchPattern } = body;
        
        return Response.json({
          success: true,
          injectionConfigured: {
            targetType,
            matchPattern,
            injectionType: injectionCode.includes('script') ? 'JavaScript' :
                          injectionCode.includes('<iframe') ? 'iframe' :
                          injectionCode.includes('redirect') ? 'redirect' : 'generic',
            active: true,
            warning: 'Injection configured for simulation only'
          }
        }, { headers: corsHeaders });
      }
      
      // Detection signatures
      if (path === '/api/detection/signatures') {
        return Response.json({
          signatures: [
            { id: 'SIG-001', name: 'ARP Table Anomaly', severity: 'high', category: 'arp' },
            { id: 'SIG-002', name: 'DNS Query Anomaly', severity: 'medium', category: 'dns' },
            { id: 'SIG-003', name: 'SSL Certificate Mismatch', severity: 'critical', category: 'ssl' },
            { id: 'SIG-004', name: 'Cookie Theft Pattern', severity: 'critical', category: 'http' },
            { id: 'SIG-005', name: 'Transparent Proxy Detected', severity: 'high', category: 'proxy' },
            { id: 'SIG-006', name: 'Unexpected Redirect Chain', severity: 'medium', category: 'http' },
            { id: 'SIG-007', name: 'HSTS Violation', severity: 'high', category: 'ssl' },
            { id: 'SIG-008', name: 'DNS Amplification Traffic', severity: 'critical', category: 'dns' }
          ]
        }, { headers: corsHeaders });
      }
      
      // Audit network for MITM vulnerabilities
      if (path === '/api/audit/network' && req.method === 'POST') {
        const body = await req.json();
        const { networkRange, scanType } = body;
        
        return Response.json({
          auditId: `AUDIT-${Date.now()}`,
          scannedAt: new Date().toISOString(),
          networkRange: networkRange || '192.168.1.0/24',
          findings: {
            critical: [
              { finding: 'No ARP protection configured', hosts: 'All switches', recommendation: 'Enable DAI' },
              { finding: 'DNSSEC not enforced', hosts: 'All DNS servers', recommendation: 'Deploy DNSSEC' }
            ],
            high: [
              { finding: 'HSTS not deployed on web services', hosts: 'web-01, web-02', recommendation: 'Add HSTS headers' },
              { finding: 'No certificate pinning in mobile apps', hosts: 'Mobile endpoints', recommendation: 'Implement HPKP' }
            ],
            medium: [
              { finding: 'DHCP snooping disabled', hosts: 'access-switches', recommendation: 'Enable DHCP snooping' }
            ]
          },
          overallRiskScore: 78,
          remediationPriority: ['Deploy DAI', 'Enable DNSSEC', 'Configure HSTS']
        }, { headers: corsHeaders });
      }
      
      // Generate report
      if (path === '/api/report' && req.method === 'POST') {
        return Response.json({
          reportId: `RPT-${Date.now()}`,
          generatedAt: new Date().toISOString(),
          title: 'MITM Vulnerability Assessment Report',
          executiveSummary: {
            totalFindings: 12,
            critical: 3,
            high: 4,
            medium: 3,
            low: 2,
            overallRisk: 'HIGH'
          },
          sections: [
            { title: 'ARP Security', status: 'VULNERABLE', findings: 2 },
            { title: 'DNS Security', status: 'VULNERABLE', findings: 3 },
            { title: 'TLS Configuration', status: 'NEEDS_IMPROVEMENT', findings: 4 },
            { title: 'Application Security', status: 'ACCEPTABLE', findings: 3 }
          ],
          recommendations: [
            'Implement Dynamic ARP Inspection on all switches',
            'Deploy DNSSEC for internal domains',
            'Enforce HSTS across all web properties',
            'Enable certificate transparency monitoring'
          ]
        }, { headers: corsHeaders });
      }
      
      return Response.json({
        error: 'Not Found',
        endpoints: ['GET /health', 'GET /api/attacks', 'GET /api/attacks/:id', 'POST /api/simulate',
                   'POST /api/capture/start', 'POST /api/capture/stop', 'GET /api/capture/sessions',
                   'GET /api/capture/credentials', 'POST /api/inject', 'GET /api/detection/signatures',
                   'POST /api/audit/network', 'POST /api/report']
      }, { status: 404, headers: corsHeaders });
      
    } catch (error: any) {
      return Response.json({ error: error.message }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🔗 SECURITI MITM PROXY SUITE                              ║
║   ─────────────────────────────                               ║
║   Network Interception Simulator                              ║
║                                                               ║
║   Features:                                                   ║
║   • ${mitmAttacks.length} MITM Attack Techniques                           ║
║   • ARP/DNS/SSL/HTTP Categories                               ║
║   • Session Capture Simulation                                ║
║   • Injection Framework                                       ║
║   • Detection Signatures                                      ║
║   • Report Generation                                         ║
║                                                               ║
║   Port: ${PORT}                                                  ║
║   Status: Running ✅                                           ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);

console.log(`[MITM Proxy Suite] Started on http://localhost:${PORT}`);
