/**
 * SECURITI Exfiltration Toolkit
 * Port: 3138
 * Purpose: Simulate data exfiltration techniques for DLP testing and incident response training
 */

const PORT = 3138;

interface ExfiltrationMethod {
  id: string;
  name: string;
  category: 'dns' | 'http' | 'icmp' | 'steganography' | 'encrypted' | 'covert';
  channelType: string;
  maxDataRate: string;
  detectionDifficulty: 'easy' | 'medium' | 'hard';
  description: string;
  howItWorks: string;
  indicators: string[];
  prevention: string[];
}

const methods: ExfiltrationMethod[] = [
  // DNS EXFILTRATION
  {
    id: 'dns-tunneling',
    name: 'DNS Tunneling',
    category: 'dns',
    channelType: 'DNS (Port 53)',
    maxDataRate: '~5 KB/s (low bandwidth)',
    detectionDifficulty: 'hard',
    description: 'Encode data in DNS queries/responses to bypass firewalls',
    howItWorks: 'Data encoded in subdomain names or TXT record responses. DNS tunnel client/server handles encoding/decoding.',
    indicators: ['High volume of DNS queries to single domain', 'Unusual query lengths', 'DNS to non-standard TLDs'],
    prevention: ['DNS monitoring for tunnel signatures', 'Query length analysis', 'DNS firewalling']
  },
  {
    id: 'dns-exfil-base64',
    name: 'DNS Base64 Exfiltration',
    category: 'dns',
    channelType: 'DNS TXT Records',
    maxDataRate: '~2 KB/s',
    detectionDifficulty: 'medium',
    description: 'Exfiltrate data via base64-encoded DNS TXT records',
    howItWorks: 'Split data into chunks, base64 encode each chunk, store as TXT record value on controlled domain.',
    indicators: ['Many TXT record lookups', 'Base64 patterns in queries', 'Consistent query timing'],
    prevention: ['TXT record logging', 'Base64 pattern detection', 'Anomaly alerting']
  },

  // HTTP/HTTPS EXFILTRATION
  {
    id: 'http-get-exfil',
    name: 'HTTP GET Parameter Exfiltration',
    category: 'http',
    channelType: 'HTTP (Port 80/443)',
    maxDataRate: '~100 KB/s (depends on rate limits)',
    detectionDifficulty: 'easy',
    description: 'Embed stolen data in HTTP GET request parameters',
    howItWorks: 'Data encoded in URL parameters of GET requests to attacker-controlled server. Looks like normal web traffic.',
    indicators: ['Unusual URL lengths', 'Encoded data in URLs', 'Requests to unknown domains'],
    prevention: ['URL length monitoring', 'DLP inspection of outbound HTTP', 'Proxy logging']
  },
  {
    id: 'http-cookie-exfil',
    name: 'HTTP Cookie Exfiltration',
    category: 'http',
    channelType: 'HTTP Cookies',
    maxDataRate: '~50 KB/s',
    detectionDifficulty: 'medium',
    description: 'Hide exfiltrated data in cookie values',
    howItWorks: 'Set cookies with encoded data values. Attacker-controlled domain reads cookies via response headers.',
    indicators: ['Large cookie values', 'Cookies set by non-standard domains', 'Cookie data looks encoded'],
    prevention: ['Cookie inspection', 'Size limits on cookies', 'SameSite enforcement']
  },
  {
    id: 'https-header-exfil',
    name: 'Custom Header Exfiltration',
    category: 'http',
    channelType: 'HTTP Headers',
    maxDataRate: '~200 KB/s',
    detectionDifficulty: 'medium',
    description: 'Use custom HTTP headers to smuggle data out',
    howItWorks: 'Add custom headers (X-Custom-Data, X-Forwarded-For abuse) containing encoded data.',
    indicators: ['Unusual custom headers', 'Header values contain encoded data', 'Header size anomalies'],
    prevention: ['Header inspection', 'Allow-list headers', 'WAF header analysis']
  },

  // ICMP EXFILTRATION
  {
    id: 'icmp-payload',
    name: 'ICMP Payload Exfiltration',
    category: 'icmp',
    channelType: 'ICMP Echo (Ping)',
    maxDataRate: '~1 KB/s (very low)',
    detectionDifficulty: 'hard',
    description: 'Hide data in ICMP echo request/reply payloads',
    howItWorks: 'Encode data in ICMP payload field (up to 1472 bytes per packet). Often allowed through firewalls.',
    indicators: ['ICMP packets with full-size payloads', 'Regular ICMP timing/patterns', 'ICMP to unusual destinations'],
    prevention: ['ICMP payload inspection', 'ICMP rate limiting', 'Protocol anomaly detection']
  },
  {
    id: 'icmp-tunnel',
    name: 'ICMP Tunneling',
    category: 'icmp',
    channelType: 'ICMP Tunnel',
    maxDataRate: '~500 B/s',
    detectionDifficulty: 'hard',
    description: 'Establish bidirectional tunnel over ICMP',
    howItWorks: 'Use tools like icmptunnel, ptunnel to create TCP-over-ICMP tunnel for arbitrary data transfer.',
    indicators: ['Consistent bidirectional ICMP traffic', 'ICMP with data beyond normal ping', 'Tunnel handshake patterns'],
    prevention: ['ICMP deep packet inspection', 'Protocol anomaly detection', 'Block unnecessary ICMP']
  },

  // STEGANOGRAPHY
  {
    id: 'image-stego-exfil',
    name: 'Image Steganography Exfiltration',
    category: 'steganography',
    channelType: 'Image Files (JPG/PNG)',
    maxDataRate: '~10% of image file size',
    detectionDifficulty: 'hard',
    description: 'Hide data inside image files using steganography',
    howItWorks: 'Encode data in least significant bits of pixel values. Image uploaded to image hosting/sharing site.',
    indicators: ['Statistical anomalies in images', 'Unusual image upload patterns', 'Large volumes of image uploads'],
    prevention: ['Steganalysis of outgoing images', 'Image format normalization', 'Upload scanning']
  },
  {
    id: 'document-stego-exfil',
    name: 'Document Steganography',
    category: 'steganography',
    channelType: 'Documents (PDF/DOCX)',
    maxDataRate: '~50+ KB per document',
    detectionDifficulty: 'hard',
    description: 'Hide data in document metadata, whitespace, or hidden layers',
    howItWorks: 'Encode data in PDF comments, DOCX XML metadata, font kerning, or invisible text.',
    indicators: ['Unusual metadata in documents', 'Document contains hidden data (stegdetect)', 'Whitespace anomalies'],
    prevention: ['Document sanitization', 'Metadata stripping', 'Steganalysis on egress']
  },

  // ENCRYPTED COVERT CHANNELS
  {
    id: 'dns-over-https',
    name: 'DoH Covert Channel',
    category: 'encrypted',
    channelType: 'DNS over HTTPS (Port 443)',
    maxDataRate: '~20 KB/s',
    detectionDifficulty: 'very-hard',
    description: 'Use encrypted DNS as covert channel',
    howItWorks: 'Leverage DoH (DNS over HTTPS) to encrypt tunneled data. Looks like legitimate encrypted DNS traffic.',
    indicators: ['High volume DoH to single resolver', 'DoH query patterns match tunnel signatures', 'Unusual user-agent strings'],
    prevention: ['DoH traffic analysis', 'TLS inspection (if possible)', 'Behavioral heuristics']
  },
  {
    id: 'websocket-exfil',
    name: 'WebSocket Exfiltration',
    category: 'encrypted',
    channelType: 'WebSocket (ws:// wss://)',
    maxDataRate: '~1 MB/s+',
    detectionDifficulty: 'medium',
    description: 'Use persistent WebSocket connections for data transfer',
    howItWorks: 'Establish WebSocket to attacker server, stream data over persistent connection. Looks like legitimate app traffic.',
    indicators: ['Long-lived WebSocket connections', 'High data volume over WS', 'Connections to unknown endpoints'],
    prevention: ['WebSocket proxy inspection', 'Connection duration monitoring', 'Endpoint validation']
  }
];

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
          service: 'SECURITI Exfiltration Toolkit',
          version: '1.0.0',
          port: PORT,
          totalMethods: methods.length,
          categories: ['dns', 'http', 'icmp', 'steganography', 'encrypted', 'covert']
        }, { headers: corsHeaders });
      }
      
      // List all methods
      if (path === '/api/methods') {
        const cat = url.searchParams.get('category');
        let filtered = [...methods];
        if (cat) filtered = filtered.filter(m => m.category === cat);
        
        return Response.json({ total: filtered.length, methods: filtered.map(m => ({
          id: m.id,
          name: m.name,
          category: m.category,
          channelType: m.channelType,
          detectionDifficulty: m.detectionDifficulty
        }))}, { headers: corsHeaders });
      }
      
      // Get method details
      if (path.startsWith('/api/methods/') && req.method === 'GET') {
        const id = path.split('/')[3];
        const method = methods.find(m => m.id === id);
        if (!method) return Response.json({ error: 'Method not found' }, { status: 404, headers: corsHeaders });
        return Response.json(method, { headers: corsHeaders });
      }
      
      // Simulate exfiltration test
      if (path === '/api/test/exfiltration' && req.method === 'POST') {
        const body = await req.json();
        const { methodId, dataSize, targetDomain } = body;
        
        const method = methods.find(m => m.id === methodId);
        
        // Calculate simulated metrics
        const baseRate = parseInt(method?.maxDataRate?.split(' ')[0] || '1');
        const timeRequired = Math.ceil(dataSize / (baseRate * 1024)); // seconds
        
        return Response.json({
          success: true,
          testId: `EXFIL-${Date.now()}`,
          method: method?.name || 'Unknown',
          simulatedAt: new Date().toISOString(),
          configuration: {
            dataSize: `${dataSize} bytes`,
            targetDomain: targetDomain || 'attacker.com',
            channel: method?.channelType || 'unknown'
          },
          results: {
            estimatedTimeToExfiltrate: `${timeRequired} seconds`,
            packetsRequired: Math.ceil(dataSize / 1400),
            detectionRisk: method?.detectionDifficulty === 'easy' ? 'HIGH' :
                           method?.detectionDifficulty === 'medium' ? 'MEDIUM' : 'LOW',
            likelihoodOfSuccess: method?.detectionDifficulty === 'easy' ? 30 :
                                method?.detectionDifficulty === 'medium' ? 60 : 85,
            recommendations: method?.prevention.slice(0, 3)
          },
          note: 'SIMULATION - No actual data transferred'
        }, { headers: corsHeaders });
      }
      
      // Generate detection rules
      if (path === '/api/detection/rules') {
        return Response.json({
          rules: methods.flatMap(m => m.indicators.map(indicator => ({
            ruleName: `Detect ${m.name}`,
            category: m.category,
            indicator,
            severity: m.detectionDifficulty === 'easy' ? 'high' :
                     m.detectionDifficulty === 'medium' ? 'medium' : 'low',
            action: 'alert | block | log'
          })))
        }, { headers: corsHeaders });
      }
      
      // Data encoding options
      if (path === '/api/encoding/options') {
        return Response.json({
          encodings: [
            { name: 'Base64', efficiency: '75%', detectability: 'high' },
            { name: 'Hex Encoding', efficiency: '50%', detectability: 'medium' },
            { name: 'URL Encoding', efficiency: '67%', detectability: 'high' },
            { name: 'ASCII Decimal', efficiency: '33%', detectability: 'low' },
            { name: 'XOR Obfuscation', efficiency: '90%', detectability: 'low' },
            { name: 'gzip Compression + Base64', efficiency: '90%', detectability: 'medium' }
          ]
        }, { headers: corsHeaders });
      }

      return Response.json({
        error: 'Not Found',
        endpoints: ['GET /health', 'GET /api/methods', 'GET /api/methods/:id',
                   'POST /api/test/exfiltration', 'GET /api/detection/rules', 'GET /api/encoding/options']
      }, { status: 404, headers: corsHeaders });
      
    } catch (error: any) {
      return Response.json({ error: error.message }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   📦 SECURITI EXFILTRATION TOOLKIT                           ║
║   ─────────────────────────────                               ║
║   Data Extraction Simulation                                  ║
║                                                               ║
║   Features:                                                   ║
║   • ${methods.length} Exfiltration Methods                             ║
║   • Multiple Channel Types                                    ║
║   • Detection Difficulty Scoring                              ║
║   • Prevention Recommendations                                 ║
║   • Simulation Engine                                         ║
║                                                               ║
║   Port: ${PORT}                                                  ║
║   Status: Running ✅                                           ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);

console.log(`[Exfiltration Toolkit] Started on http://localhost:${PORT}`);
