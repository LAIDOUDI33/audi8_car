/**
 * Tool Registry - Shared configuration for all 30+ security tools
 * This is the SINGLE SOURCE OF TRUTH for tool definitions
 * Ports verified against actual microservice configurations
 */

export interface ToolConfig {
  port: number;
  category: string;
  description: string;
}

export const TOOL_REGISTRY: Record<string, ToolConfig> = {
  // Core Services (Ports 3008-3012)
  'port-scanner': { port: 3008, category: 'Core', description: 'TCP/UDP port scanning with banner grabbing' },
  'service-fingerprinter': { port: 3009, category: 'Core', description: 'Service detection and OS fingerprinting' },
  'web-scanner': { port: 3010, category: 'Core', description: 'Web vulnerability scanning (OWASP Top 10)' },
  'exploit-verifier': { port: 3011, category: 'Core', description: 'False positive elimination & verification' },
  'attack-mapper': { port: 3012, category: 'Core', description: 'Attack path mapping & MITRE ATT&CK' },
  'tls-analyzer': { port: 3013, category: 'Core', description: 'SSL/TLS certificate & cipher analysis' },

  // Reconnaissance Suite (Ports 3020-3023, 3062)
  'dns-enumerator': { port: 3020, category: 'Reconnaissance', description: 'DNS enumeration & zone transfer' },
  'subdomain-scanner': { port: 3021, category: 'Reconnaissance', description: 'Subdomain discovery & enumeration' },
  'tech-detector': { port: 3022, category: 'Reconnaissance', description: 'Technology stack fingerprinting' },
  'waf-detector': { port: 3023, category: 'Reconnaissance', description: 'WAF/IDS/IPS detection (50+ signatures)' },
  'host-discovery': { port: 3062, category: 'Reconnaissance', description: 'Network host discovery & ping sweep' },

  // Discovery Tools (Ports 3030-3031)
  'directory-buster': { port: 3030, category: 'Discovery', description: 'Directory/file brute forcing' },
  'fuzzer': { port: 3031, category: 'Discovery', description: 'Intelligent fuzzing engine' },

  // Vulnerability Scanners (Ports 3040-3049)
  'sqli-scanner': { port: 3040, category: 'Vulnerability Scanner', description: 'SQL Injection (500+ payloads)' },
  'xss-scanner': { port: 3041, category: 'Vulnerability Scanner', description: 'Cross-Site Scripting (1000+ payloads)' },
  'ssrf-scanner': { port: 3042, category: 'Vulnerability Scanner', description: 'Server-Side Request Forgery' },
  'cmdi-scanner': { port: 3043, category: 'Vulnerability Scanner', description: 'Command Injection detection' },
  'xxe-scanner': { port: 3044, category: 'Vulnerability Scanner', description: 'XML External Entity injection' },
  'path-traversal-scanner': { port: 3045, category: 'Vulnerability Scanner', description: 'Path Traversal/LFI/RFI' },
  'csrf-scanner': { port: 3046, category: 'Vulnerability Scanner', description: 'CSRF token analysis' },
  'headers-scanner': { port: 3047, category: 'Vulnerability Scanner', description: 'Security headers auditor' },
  'auth-scanner': { port: 3048, category: 'Vulnerability Scanner', description: 'Authentication security tester' },
  'disclosure-scanner': { port: 3049, category: 'Vulnerability Scanner', description: 'Information disclosure scanner' },

  // Attack & Exploitation Tools (Ports 3050-3054)
  'brute-forcer': { port: 3050, category: 'Attack', description: 'Credential brute force attacks' },
  'hash-cracker': { port: 3051, category: 'Attack', description: 'Hash cracking (MD5,SHA,BCrypt etc)' },
  'post-exploit': { port: 3052, category: 'Attack', description: 'Post-exploitation & privilege escalation' },
  'api-scanner': { port: 3053, category: 'Attack', description: 'REST/GraphQL API security' },
  'container-scanner': { port: 3054, category: 'Attack', description: 'Container/Docker security scanning' },

  // Cloud & Compliance (Ports 3060-3061)
  'cloud-scanner': { port: 3060, category: 'Cloud', description: 'Cloud security posture (AWS,Azure,GCP)' },
  'compliance-checker': { port: 3061, category: 'Compliance', description: 'CIS,NIST,PCI-DSS,HIPAA compliance' },
};

/**
 * Get default endpoints for a tool based on its name/type
 */
export function getDefaultEndpoints(toolName: string): string[] {
  const endpointMap: Record<string, string[]> = {
    'port-scanner': ['/api/scan', '/api/scan/tcp', '/api/scan/udp', '/health'],
    'service-fingerprinter': ['/api/fingerprint', '/api/banners', '/health'],
    'web-scanner': ['/api/scan', '/api/scan/sqli', '/api/scan/xss', '/api/scan/ssrf', '/health'],
    'tls-analyzer': ['/api/analyze', '/api/certificate', '/api/protocols', '/api/ciphers', '/api/vulnerabilities', '/health'],
    'exploit-verifier': ['/api/verify', '/api/verify/batch', '/health'],
    'attack-mapper': ['/api/map', '/api/paths', '/api/graph', '/health'],
    'dns-enumerator': ['/api/enumerate', '/api/records', '/health'],
    'subdomain-scanner': ['/api/scan', '/api/discover', '/health'],
    'tech-detector': ['/api/detect', '/api/stack', '/health'],
    'waf-detector': ['/api/detect', '/api/identify', '/health'],
    'host-discovery': ['/api/discover', '/api/ping', '/health'],
    'sqli-scanner': ['/api/scan', '/api/test', '/health'],
    'xss-scanner': ['/api/scan', '/api/test', '/health'],
    'ssrf-scanner': ['/api/scan', '/api/test', '/health'],
    'cmdi-scanner': ['/api/scan', '/api/test', '/health'],
    'xxe-scanner': ['/api/scan', '/api/test', '/health'],
    'path-traversal-scanner': ['/api/scan', '/api/test', '/health'],
    'csrf-scanner': ['/api/scan', '/api/generate', '/api/test', '/health'],
    'headers-scanner': ['/api/analyze', '/api/check', '/health'],
    'auth-scanner': ['/api/scan', '/api/test', '/health'],
    'disclosure-scanner': ['/api/scan', '/api/check', '/health'],
    'directory-buster': ['/api/scan', '/api/wordlists', '/health'],
    'fuzzer': ['/api/fuzz', '/api/session', '/api/dashboard', '/health'],
    'brute-forcer': ['/api/attack', '/api/sessions', '/health'],
    'hash-cracker': ['/api/crack', '/api/identify', '/health'],
    'post-exploit': ['/api/execute', '/api/collect', '/health'],
    'api-scanner': ['/api/scan', '/api/test', '/health'],
    'container-scanner': ['/api/scan', '/api/images', '/health'],
    'cloud-scanner': ['/api/scan', '/api/assets', '/health'],
    'compliance-checker': ['/api/check', '/api/report', '/health'],
  };

  return endpointMap[toolName] || ['/api/execute', '/health'];
}
