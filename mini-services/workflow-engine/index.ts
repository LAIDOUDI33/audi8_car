import { Hono } from 'hono';
import { serve } from '@hono/node-server';
import { v4 as uuidv4 } from 'uuid';
import cron from 'node-cron';

const app = new Hono();
const PORT = 3180;

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface WorkflowNode {
  id: string;
  type: 'tool' | 'condition' | 'loop' | 'parallel' | 'delay' | 'variable' | 'notification';
  name: string;
  toolId?: string;
  config: Record<string, any>;
  position?: { x: number; y: number };
  nextNodes?: string[];
  conditionConfig?: {
    variable: string;
    operator: 'equals' | 'not_equals' | 'contains' | 'greater_than' | 'less_than' | 'exists';
    value: any;
    truePath?: string;
    falsePath?: string;
  };
  loopConfig?: {
    maxIterations: number;
    breakCondition?: {
      variable: string;
      operator: string;
      value: any;
    };
  };
  parallelNodes?: string[];
  retryConfig?: {
    maxRetries: number;
    retryDelay: number;
    backoffMultiplier: number;
  };
}

interface WorkflowConnection {
  id: string;
  sourceNodeId: string;
  targetNodeId: string;
  sourceHandle?: string;
  targetHandle?: string;
  label?: string;
}

interface WorkflowVariable {
  name: string;
  value: any;
  type: 'string' | 'number' | 'boolean' | 'array' | 'object';
  scope: 'global' | 'local' | 'output';
  sourceTool?: string;
  expression?: string;
}

interface WorkflowTrigger {
  type: 'manual' | 'schedule' | 'webhook' | 'api' | 'event';
  schedule?: string; // cron expression
  webhookSecret?: string;
  eventType?: string;
  enabled: boolean;
}

interface WorkflowDefinition {
  nodes: WorkflowNode[];
  connections: WorkflowConnection[];
  variables: WorkflowVariable[];
  globalVariables: Record<string, any>;
}

interface Workflow {
  id: string;
  name: string;
  description: string;
  definition: WorkflowDefinition;
  trigger: WorkflowTrigger;
  status: 'draft' | 'active' | 'paused' | 'archived';
  createdAt: string;
  updatedAt: string;
  lastExecutedAt?: string;
  executionCount: number;
  tags: string[];
  icon?: string;
  category: string;
}

interface ExecutionStepResult {
  nodeId: string;
  nodeName: string;
  status: 'pending' | 'running' | 'success' | 'failed' | 'skipped' | 'retrying';
  startTime: string;
  endTime?: string;
  duration?: number;
  output?: Record<string, any>;
  error?: string;
  retryCount?: number;
  logs: string[];
}

interface ExecutionLog {
  id: string;
  workflowId: string;
  workflowName: string;
  status: 'running' | 'completed' | 'failed' | 'cancelled' | 'timeout';
  startTime: string;
  endTime?: string;
  duration?: number;
  triggerType: string;
  triggeredBy?: string;
  steps: ExecutionStepResult[];
  finalOutput?: Record<string, any>;
  error?: string;
  variables: Record<string, any>;
}

interface ScheduledRun {
  id: string;
  workflowId: string;
  cronExpression: string;
  nextRun: string;
  lastRun?: string;
  enabled: boolean;
  createdAt: string;
  runHistory: string[]; // execution log IDs
}

// ============================================================================
// IN-MEMORY STORAGE
// ============================================================================

const workflows = new Map<string, Workflow>();
const executionLogs = new Map<string, ExecutionLog>();
const scheduledRuns = new Map<string, ScheduledRun>();
const activeExecutions = new Map<string, boolean>();
const webhookListeners = new Map<string, string[]>(); // secret -> workflowIds

// ============================================================================
// BUILT-IN TEMPLATES
// ============================================================================

const BUILTIN_TEMPLATES = [
  {
    id: 'quick-scan',
    name: 'Quick Scan',
    description: 'Basic vulnerability assessment for rapid security checks',
    icon: '🔍',
    category: 'assessment',
    definition: {
      nodes: [
        { id: 'n1', type: 'tool', name: 'Port Scanner', toolId: 'port-scanner', config: { target: '${target}', ports: '1-1000' }, position: { x: 100, y: 100 }, nextNodes: ['n2'] },
        { id: 'n2', type: 'tool', name: 'Service Detection', toolId: 'service-fingerprinter', config: { target: '${target}' }, position: { x: 300, y: 100 }, nextNodes: ['n3'] },
        { id: 'n3', type: 'tool', name: 'Vulnerability Scan', toolId: 'web-scanner', config: { url: '${target}', scanType: 'quick' }, position: { x: 500, y: 100 } }
      ],
      connections: [
        { id: 'c1', sourceNodeId: 'n1', targetNodeId: 'n2' },
        { id: 'c2', sourceNodeId: 'n2', targetNodeId: 'n3' }
      ],
      variables: [],
      globalVariables: { target: '', ports: '1-1000' }
    },
    trigger: { type: 'manual', enabled: true },
    tags: ['quick', 'scan', 'basic']
  },
  {
    id: 'full-pentest',
    name: 'Full Pentest',
    description: 'Complete penetration test sequence from recon to exploitation',
    icon: '🎯',
    category: 'pentest',
    definition: {
      nodes: [
        { id: 'n1', type: 'tool', name: 'DNS Enumeration', toolId: 'dns-enumerator', config: { domain: '${domain}' }, position: { x: 50, y: 50 }, nextNodes: ['n2'] },
        { id: 'n2', type: 'tool', name: 'Subdomain Discovery', toolId: 'subdomain-scanner', config: { domain: '${domain}' }, position: { x: 250, y: 50 }, nextNodes: ['n3'] },
        { id: 'n3', type: 'tool', name: 'Port Scanning', toolId: 'port-scanner', config: { targets: '${n2.output.subdomains}' }, position: { x: 450, y: 50 }, nextNodes: ['n4'] },
        { id: 'n4', type: 'tool', name: 'Service Fingerprinting', toolId: 'service-fingerprinter', config: { target: '${target}' }, position: { x: 650, y: 50 }, nextNodes: ['n5'] },
        { id: 'n5', type: 'tool', name: 'Web Vulnerability Scan', toolId: 'web-scanner', config: { url: '${target}' }, position: { x: 850, y: 50 }, nextNodes: ['n6'] },
        { id: 'n6', type: 'condition', name: 'Vulns Found?', conditionConfig: { variable: '${n5.output.vulnerabilities.length}', operator: 'greater_than', value: 0, truePath: 'n7', falsePath: 'n9' }, position: { x: 1050, y: 50 } },
        { id: 'n7', type: 'tool', name: 'Exploit Verification', toolId: 'exploit-verifier', config: { vulns: '${n5.output.vulnerabilities}' }, position: { x: 1250, y: 0 }, nextNodes: ['n8'] },
        { id: 'n8', type: 'tool', name: 'Post-Exploitation', toolId: 'post-exploit', config: { target: '${target}' }, position: { x: 1450, y: 0 } },
        { id: 'n9', type: 'tool', name: 'Generate Report', toolId: 'report-generator', config: { format: 'pdf' }, position: { x: 1250, y: 150 } }
      ],
      connections: [
        { id: 'c1', sourceNodeId: 'n1', targetNodeId: 'n2' },
        { id: 'c2', sourceNodeId: 'n2', targetNodeId: 'n3' },
        { id: 'c3', sourceNodeId: 'n3', targetNodeId: 'n4' },
        { id: 'c4', sourceNodeId: 'n4', targetNodeId: 'n5' },
        { id: 'c5', sourceNodeId: 'n5', targetNodeId: 'n6' },
        { id: 'c6', sourceNodeId: 'n6', targetNodeId: 'n7', label: 'Yes' },
        { id: 'c7', sourceNodeId: 'n6', targetNodeId: 'n9', label: 'No' },
        { id: 'c8', sourceNodeId: 'n7', targetNodeId: 'n8' }
      ],
      variables: [],
      globalVariables: { domain: '', target: '' }
    },
    trigger: { type: 'manual', enabled: true },
    tags: ['pentest', 'full', 'comprehensive']
  },
  {
    id: 'web-app-assessment',
    name: 'Web App Assessment',
    description: 'OWASP-focused web application security testing',
    icon: '🌐',
    category: 'web',
    definition: {
      nodes: [
        { id: 'n1', type: 'tool', name: 'Technology Detection', toolId: 'tech-detector', config: { url: '${url}' }, position: { x: 50, y: 80 }, nextNodes: ['n2'] },
        { id: 'n2', type: 'tool', name: 'WAF Detection', toolId: 'waf-detector', config: { url: '${url}' }, position: { x: 250, y: 80 }, nextNodes: ['n3'] },
        { id: 'n3', type: 'parallel', name: 'OWASP Checks', parallelNodes: ['n4', 'n5', 'n6', 'n7'], position: { x: 450, y: 80 } },
        { id: 'n4', type: 'tool', name: 'SQL Injection Test', toolId: 'sqli-scanner', config: { url: '${url}' }, position: { x: 650, y: 0 } },
        { id: 'n5', type: 'tool', name: 'XSS Scanner', toolId: 'xss-scanner', config: { url: '${url}' }, position: { x: 650, y: 80 } },
        { id: 'n6', type: 'tool', name: 'CSRF Testing', toolId: 'csrf-scanner', config: { url: '${url}' }, position: { x: 650, y: 160 } },
        { id: 'n7', type: 'tool', name: 'SSRF Scanner', toolId: 'ssrf-scanner', config: { url: '${url}' }, position: { x: 650, y: 240 } },
        { id: 'n8', type: 'tool', name: 'API Security', toolId: 'api-scanner', config: { targetUrl: '${url}' }, position: { x: 850, y: 80 }, nextNodes: ['n9'] },
        { id: 'n9', type: 'tool', name: 'Directory Bruteforce', toolId: 'directory-buster', config: { url: '${url}' }, position: { x: 1050, y: 80 } }
      ],
      connections: [
        { id: 'c1', sourceNodeId: 'n1', targetNodeId: 'n2' },
        { id: 'c2', sourceNodeId: 'n2', targetNodeId: 'n3' },
        { id: 'c3', sourceNodeId: 'n3', targetNodeId: 'n4' },
        { id: 'c4', sourceNodeId: 'n3', targetNodeId: 'n5' },
        { id: 'c5', sourceNodeId: 'n3', targetNodeId: 'n6' },
        { id: 'c6', sourceNodeId: 'n3', targetNodeId: 'n7' },
        { id: 'c7', sourceNodeId: 'n4', targetNodeId: 'n8' },
        { id: 'c8', sourceNodeId: 'n5', targetNodeId: 'n8' },
        { id: 'c9', sourceNodeId: 'n6', targetNodeId: 'n8' },
        { id: 'c10', sourceNodeId: 'n7', targetNodeId: 'n8' },
        { id: 'c11', sourceNodeId: 'n8', targetNodeId: 'n9' }
      ],
      variables: [],
      globalVariables: { url: '' }
    },
    trigger: { type: 'manual', enabled: true },
    tags: ['owasp', 'web', 'application']
  },
  {
    id: 'cloud-security',
    name: 'Cloud Security',
    description: 'Multi-cloud security assessment for AWS, Azure, GCP',
    icon: '☁️',
    category: 'cloud',
    definition: {
      nodes: [
        { id: 'n1', type: 'tool', name: 'Cloud Asset Discovery', toolId: 'cloud-scanner', config: { provider: '${provider}', region: '${region}' }, position: { x: 50, y: 100 }, nextNodes: ['n2', 'n3'] },
        { id: 'n2', type: 'tool', name: 'IAM Policy Analysis', toolId: 'cloud-pentest-suite', config: { module: 'iam-audit' }, position: { x: 300, y: 50 } },
        { id: 'n3', type: 'tool', name: 'Storage Security Check', toolId: 'cloud-pentest-suite', config: { module: 'storage-scan' }, position: { x: 300, y: 200 } },
        { id: 'n4', type: 'tool', name: 'Container Security', toolId: 'container-scanner', config: { image: '*' }, position: { x: 550, y: 125 }, nextNodes: ['n5'] },
        { id: 'n5', type: 'tool', name: 'Compliance Check', toolId: 'compliance-checker', config: { framework: 'CIS', cloud: true }, position: { x: 750, y: 125 } }
      ],
      connections: [
        { id: 'c1', sourceNodeId: 'n1', targetNodeId: 'n2' },
        { id: 'c2', sourceNodeId: 'n1', targetNodeId: 'n3' },
        { id: 'c3', sourceNodeId: 'n2', targetNodeId: 'n4' },
        { id: 'c4', sourceNodeId: 'n3', targetNodeId: 'n4' },
        { id: 'c5', sourceNodeId: 'n4', targetNodeId: 'n5' }
      ],
      variables: [],
      globalVariables: { provider: 'aws', region: 'us-east-1' }
    },
    trigger: { type: 'schedule', schedule: '0 2 * * *', enabled: true },
    tags: ['cloud', 'aws', 'azure', 'gcp']
  },
  {
    id: 'red-team-ops',
    name: 'Red Team Ops',
    description: 'Adversary simulation and red team operations workflow',
    icon: '🔴',
    category: 'offensive',
    definition: {
      nodes: [
        { id: 'n1', type: 'tool', name: 'OSINT Gathering', toolId: 'osint-module', config: { target: '${target}' }, position: { x: 50, y: 100 }, nextNodes: ['n2'] },
        { id: 'n2', type: 'tool', name: 'Phishing Portal Setup', toolId: 'phishing-portal-generator', config: { target: '${target}', template: 'corporate' }, position: { x: 250, y: 100 }, nextNodes: ['n3'] },
        { id: 'n3', type: 'condition', name: 'Credentials Captured?', conditionConfig: { variable: '${n2.output.captured}', operator: 'greater_than', value: 0, truePath: 'n4', falsePath: 'n3' }, position: { x: 450, y: 100 } },
        { id: 'n4', type: 'tool', name: 'Credential Analysis', toolId: 'credential-harvester', config: { analyze: true }, position: { x: 650, y: 50 }, nextNodes: ['n5'] },
        { id: 'n5', type: 'tool', name: 'Initial Access', toolId: 'brute-forcer', config: { target: '${target}', credentials: '${n4.output.valid_creds}' }, position: { x: 850, y: 50 }, nextNodes: ['n6'] },
        { id: 'n6', type: 'tool', name: 'Lateral Movement', toolId: 'lateral-movement', config: { technique: 'pass-the-hash' }, position: { x: 1050, y: 50 }, nextNodes: ['n7'] },
        { id: 'n7', type: 'tool', name: 'Persistence', toolId: 'persistence-toolkit', config: { method: 'registry-key' }, position: { x: 1250, y: 50 }, nextNodes: ['n8'] },
        { id: 'n8', type: 'tool', name: 'Exfiltration Simulation', toolId: 'exfiltration-toolkit', config: { method: 'dns-tunneling' }, position: { x: 1450, y: 50 } }
      ],
      connections: [
        { id: 'c1', sourceNodeId: 'n1', targetNodeId: 'n2' },
        { id: 'c2', sourceNodeId: 'n2', targetNodeId: 'n3' },
        { id: 'c3', sourceNodeId: 'n3', targetNodeId: 'n4', label: 'Yes' },
        { id: 'c4', sourceNodeId: 'n3', targetNodeId: 'n2', label: 'No (Retry)' },
        { id: 'c5', sourceNodeId: 'n4', targetNodeId: 'n5' },
        { id: 'c6', sourceNodeId: 'n5', targetNodeId: 'n6' },
        { id: 'c7', sourceNodeId: 'n6', targetNodeId: 'n7' },
        { id: 'c8', sourceNodeId: 'n7', targetNodeId: 'n8' }
      ],
      variables: [],
      globalVariables: { target: '' }
    },
    trigger: { type: 'manual', enabled: true },
    tags: ['red-team', 'adversary', 'simulation']
  },
  {
    id: 'compliance-audit',
    name: 'Compliance Audit',
    description: 'CIS/NIST/PCI-DSS/HIPAA compliance checking workflow',
    icon: '📋',
    category: 'compliance',
    definition: {
      nodes: [
        { id: 'n1', type: 'tool', name: 'Asset Inventory', toolId: 'cloud-scanner', config: { provider: 'all' }, position: { x: 50, y: 150 }, nextNodes: ['n2', 'n3', 'n4'] },
        { id: 'n2', type: 'tool', name: 'CIS Benchmark', toolId: 'compliance-checker', config: { framework: 'CIS' }, position: { x: 300, y: 50 } },
        { id: 'n3', type: 'tool', name: 'NIST Assessment', toolId: 'compliance-checker', config: { framework: 'NIST' }, position: { x: 300, y: 150 } },
        { id: 'n4', type: 'tool', name: 'PCI-DSS Check', toolId: 'compliance-checker', config: { framework: 'PCI-DSS' }, position: { x: 300, y: 250 } },
        { id: 'n5', type: 'tool', name: 'HIPAA Validation', toolId: 'compliance-checker', config: { framework: 'HIPAA' }, position: { x: 300, y: 350 } },
        { id: 'n6', type: 'tool', name: 'Aggregate Results', toolId: 'compliance-checker', config: { action: 'aggregate' }, position: { x: 550, y: 200 }, nextNodes: ['n7'] },
        { id: 'n7', type: 'tool', name: 'Generate Report', toolId: 'report-generator', config: { format: 'pdf', includeRemediation: true }, position: { x: 750, y: 200 } }
      ],
      connections: [
        { id: 'c1', sourceNodeId: 'n1', targetNodeId: 'n2' },
        { id: 'c2', sourceNodeId: 'n1', targetNodeId: 'n3' },
        { id: 'c3', sourceNodeId: 'n1', targetNodeId: 'n4' },
        { id: 'c4', sourceNodeId: 'n1', targetNodeId: 'n5' },
        { id: 'c5', sourceNodeId: 'n2', targetNodeId: 'n6' },
        { id: 'c6', sourceNodeId: 'n3', targetNodeId: 'n6' },
        { id: 'c7', sourceNodeId: 'n4', targetNodeId: 'n6' },
        { id: 'c8', sourceNodeId: 'n5', targetNodeId: 'n6' },
        { id: 'c9', sourceNodeId: 'n6', targetNodeId: 'n7' }
      ],
      variables: [],
      globalVariables: {}
    },
    trigger: { type: 'schedule', schedule: '0 0 * * 0', enabled: true },
    tags: ['compliance', 'cis', 'nist', 'pci-dss', 'hipaa']
  },
  {
    id: 'iot-assessment',
    name: 'IoT Assessment',
    description: 'Device discovery to exploitation for IoT environments',
    icon: '📡',
    category: 'iot',
    definition: {
      nodes: [
        { id: 'n1', type: 'tool', name: 'Network Discovery', toolId: 'host-discovery', config: { subnet: '${subnet}', scanType: 'arp' }, position: { x: 50, y: 100 }, nextNodes: ['n2'] },
        { id: 'n2', type: 'tool', name: 'IoT Device Detection', toolId: 'iot-hacking-lab', config: { action: 'discover', range: '${subnet}' }, position: { x: 250, y: 100 }, nextNodes: ['n3'] },
        { id: 'n3', type: 'tool', name: 'Service Enumeration', toolId: 'service-fingerprinter', config: { target: '${n2.output.devices}' }, position: { x: 450, y: 100 }, nextNodes: ['n4'] },
        { id: 'n4', type: 'tool', name: 'Firmware Analysis', toolId: 'iot-hacking-lab', config: { action: 'analyze-firmware' }, position: { x: 650, y: 100 }, nextNodes: ['n5'] },
        { id: 'n5', type: 'tool', name: 'Protocol Fuzzing', toolId: 'fuzzer', config: { target: '${target}', protocol: 'mqtt' }, position: { x: 850, y: 100 }, nextNodes: ['n6'] },
        { id: 'n6', type: 'tool', name: 'CAN Bus Analysis', toolId: 'can-bus-tool', config: { interface: 'can0' }, position: { x: 1050, y: 100 } }
      ],
      connections: [
        { id: 'c1', sourceNodeId: 'n1', targetNodeId: 'n2' },
        { id: 'c2', sourceNodeId: 'n2', targetNodeId: 'n3' },
        { id: 'c3', sourceNodeId: 'n3', targetNodeId: 'n4' },
        { id: 'c4', sourceNodeId: 'n4', targetNodeId: 'n5' },
        { id: 'c5', sourceNodeId: 'n5', targetNodeId: 'n6' }
      ],
      variables: [],
      globalVariables: { subnet: '192.168.1.0/24', target: '' }
    },
    trigger: { type: 'manual', enabled: true },
    tags: ['iot', 'devices', 'firmware']
  },
  {
    id: 'incident-response',
    name: 'Incident Response',
    description: 'Forensics and analysis workflow for security incidents',
    icon: '🚨',
    category: 'response',
    definition: {
      nodes: [
        { id: 'n1', type: 'tool', name: 'Alert Triage', toolId: 'ai-analysis', config: { mode: 'triage', input: '${alert_data}' }, position: { x: 50, y: 150 }, nextNodes: ['n2'] },
        { id: 'n2', type: 'condition', name: 'Critical?', conditionConfig: { variable: '${n1.output.severity}', operator: 'equals', value: 'critical', truePath: 'n3', falsePath: 'n4' }, position: { x: 250, y: 150 } },
        { id: 'n3', type: 'tool', name: 'Immediate Containment', toolId: 'network-attacks', config: { action: 'block-ip', ip: '${n1.output.source_ip}' }, position: { x: 450, y: 50 }, nextNodes: ['n5'] },
        { id: 'n4', type: 'tool', name: 'Standard Response', toolId: 'ai-analysis', config: { mode: 'investigate' }, position: { x: 450, y: 250 }, nextNodes: ['n5'] },
        { id: 'n5', type: 'tool', name: 'Memory Forensics', toolId: 'memory-forensics', config: { capture: true }, position: { x: 650, y: 150 }, nextNodes: ['n6'] },
        { id: 'n6', type: 'tool', name: 'Disk Forensics', toolId: 'anti-forensics-kit', config: { mode: 'analyze' }, position: { x: 850, y: 150 }, nextNodes: ['n7'] },
        { id: 'n7', type: 'tool', name: 'Timeline Analysis', toolId: 'attack-mapper', config: { generateTimeline: true }, position: { x: 1050, y: 150 }, nextNodes: ['n8'] },
        { id: 'n8', type: 'tool', name: 'Report & Remediation', toolId: 'report-generator', config: { format: 'json', includeIOC: true }, position: { x: 1250, y: 150 } }
      ],
      connections: [
        { id: 'c1', sourceNodeId: 'n1', targetNodeId: 'n2' },
        { id: 'c2', sourceNodeId: 'n2', targetNodeId: 'n3', label: 'Critical' },
        { id: 'c3', sourceNodeId: 'n2', targetNodeId: 'n4', label: 'Non-Critical' },
        { id: 'c4', sourceNodeId: 'n3', targetNodeId: 'n5' },
        { id: 'c5', sourceNodeId: 'n4', targetNodeId: 'n5' },
        { id: 'c6', sourceNodeId: 'n5', targetNodeId: 'n6' },
        { id: 'c7', sourceNodeId: 'n6', targetNodeId: 'n7' },
        { id: 'c8', sourceNodeId: 'n7', targetNodeId: 'n8' }
      ],
      variables: [],
      globalVariables: { alert_data: '' }
    },
    trigger: { type: 'event', eventType: 'security.alert', enabled: true },
    tags: ['incident', 'response', 'forensics']
  }
];

// AVAILABLE TOOLS/ACTIONS
const AVAILABLE_TOOLS = [
  { id: 'port-scanner', name: 'Port Scanner', category: 'reconnaissance', description: 'Scan ports on target hosts', inputs: [{ name: 'target', type: 'string', required: true }, { name: 'ports', type: 'string', required: false }] },
  { id: 'dns-enumerator', name: 'DNS Enumerator', category: 'reconnaissance', description: 'Enumerate DNS records', inputs: [{ name: 'domain', type: 'string', required: true }] },
  { id: 'subdomain-scanner', name: 'Subdomain Scanner', category: 'reconnaissance', description: 'Discover subdomains', inputs: [{ name: 'domain', type: 'string', required: true }] },
  { id: 'service-fingerprinter', name: 'Service Fingerprinter', category: 'reconnaissance', description: 'Identify running services', inputs: [{ name: 'target', type: 'string', required: true }] },
  { id: 'tech-detector', name: 'Technology Detector', category: 'reconnaissance', description: 'Detect web technologies', inputs: [{ name: 'url', type: 'string', required: true }] },
  { id: 'waf-detector', name: 'WAF Detector', category: 'reconnaissance', description: 'Detect WAF/CDN presence', inputs: [{ name: 'url', type: 'string', required: true }] },
  { id: 'host-discovery', name: 'Host Discovery', category: 'reconnaissance', description: 'Discover hosts on network', inputs: [{ name: 'subnet', type: 'string', required: true }, { name: 'scanType', type: 'string', required: false }] },
  { id: 'directory-buster', name: 'Directory Buster', category: 'reconnaissance', description: 'Brute force directories', inputs: [{ name: 'url', type: 'string', required: true }] },
  { id: 'osint-module', name: 'OSINT Module', category: 'reconnaissance', description: 'Open source intelligence gathering', inputs: [{ name: 'target', type: 'string', required: true }] },
  { id: 'web-scanner', name: 'Web Vulnerability Scanner', category: 'scanning', description: 'Scan web applications', inputs: [{ name: 'url', type: 'string', required: true }, { name: 'scanType', type: 'string', required: false }] },
  { id: 'sqli-scanner', name: 'SQL Injection Scanner', category: 'scanning', description: 'Test for SQL injection', inputs: [{ name: 'url', type: 'string', required: true }] },
  { id: 'xss-scanner', name: 'XSS Scanner', category: 'scanning', description: 'Test for XSS vulnerabilities', inputs: [{ name: 'url', type: 'string', required: true }] },
  { id: 'csrf-scanner', name: 'CSRF Scanner', category: 'scanning', description: 'Test CSRF protection', inputs: [{ name: 'url', type: 'string', required: true }] },
  { id: 'ssrf-scanner', name: 'SSRF Scanner', category: 'scanning', description: 'Test SSRF vulnerabilities', inputs: [{ name: 'url', type: 'string', required: true }] },
  { id: 'cmdi-scanner', name: 'Command Injection Scanner', category: 'scanning', description: 'Test command injection', inputs: [{ name: 'url', type: 'string', required: true }] },
  { id: 'xxe-scanner', name: 'XXE Scanner', category: 'scanning', description: 'Test XXE vulnerabilities', inputs: [{ name: 'url', type: 'string', required: true }] },
  { id: 'api-scanner', name: 'API Security Scanner', category: 'scanning', description: 'Scan API endpoints', inputs: [{ name: 'targetUrl', type: 'string', required: true }] },
  { id: 'auth-scanner', name: 'Authentication Scanner', category: 'scanning', description: 'Test authentication mechanisms', inputs: [{ name: 'url', type: 'string', required: true }] },
  { id: 'fuzzer', name: 'Fuzzer', category: 'scanning', description: 'Fuzz testing', inputs: [{ name: 'target', type: 'string', required: true }, { name: 'protocol', type: 'string', required: false }] },
  { id: 'container-scanner', name: 'Container Scanner', category: 'scanning', description: 'Scan containers for issues', inputs: [{ name: 'image', type: 'string', required: true }] },
  { id: 'cloud-scanner', name: 'Cloud Scanner', category: 'cloud', description: 'Scan cloud infrastructure', inputs: [{ name: 'provider', type: 'string', required: true }, { name: 'region', type: 'string', required: false }] },
  { id: 'cloud-pentest-suite', name: 'Cloud Pentest Suite', category: 'cloud', description: 'Cloud penetration testing tools', inputs: [{ name: 'module', type: 'string', required: true }] },
  { id: 'compliance-checker', name: 'Compliance Checker', category: 'compliance', description: 'Check compliance frameworks', inputs: [{ name: 'framework', type: 'string', required: true }] },
  { id: 'tls-analyzer', name: 'TLS Analyzer', category: 'scanning', description: 'Analyze TLS configuration', inputs: [{ name: 'host', type: 'string', required: true }] },
  { id: 'exploit-verifier', name: 'Exploit Verifier', category: 'exploitation', description: 'Verify exploitability', inputs: [{ name: 'vulns', type: 'array', required: true }] },
  { id: 'rce-exploit-library', name: 'RCE Exploit Library', category: 'exploitation', description: 'Remote code execution exploits', inputs: [{ name: 'target', type: 'string', required: true }] },
  { id: 'post-exploit', name: 'Post Exploitation', category: 'exploitation', description: 'Post-exploitation toolkit', inputs: [{ name: 'target', type: 'string', required: true }] },
  { id: 'brute-forcer', name: 'Brute Forcer', category: 'exploitation', description: 'Brute force attacks', inputs: [{ name: 'target', type: 'string', required: true }] },
  { id: 'credential-harvester', name: 'Credential Harvester', category: 'offensive', description: 'Harvest credentials', inputs: [{ name: 'analyze', type: 'boolean', required: false }] },
  { id: 'phishing-portal-generator', name: 'Phishing Portal Generator', category: 'offensive', description: 'Generate phishing portals', inputs: [{ name: 'target', type: 'string', required: true }] },
  { id: 'lateral-movement', name: 'Lateral Movement', category: 'offensive', description: 'Lateral movement techniques', inputs: [{ name: 'technique', type: 'string', required: true }] },
  { id: 'persistence-toolkit', name: 'Persistence Toolkit', category: 'offensive', description: 'Persistence mechanisms', inputs: [{ name: 'method', type: 'string', required: true }] },
  { id: 'exfiltration-toolkit', name: 'Exfiltration Toolkit', category: 'offensive', description: 'Data exfiltration simulation', inputs: [{ name: 'method', type: 'string', required: true }] },
  { id: 'iot-hacking-lab', name: 'IoT Hacking Lab', category: 'iot', description: 'IoT security testing', inputs: [{ name: 'action', type: 'string', required: true }] },
  { id: 'can-bus-tool', name: 'CAN Bus Tool', category: 'iot', description: 'CAN bus analysis', inputs: [{ name: 'interface', type: 'string', required: true }] },
  { id: 'memory-forensics', name: 'Memory Forensics', category: 'forensics', description: 'Memory forensics analysis', inputs: [{ name: 'capture', type: 'boolean', required: false }] },
  { id: 'anti-forensics-kit', name: 'Anti-Forensics Kit', category: 'forensics', description: 'Anti-forensics detection', inputs: [{ name: 'mode', type: 'string', required: true }] },
  { id: 'attack-mapper', name: 'Attack Mapper', category: 'analysis', description: 'Map attack paths', inputs: [{ name: 'generateTimeline', type: 'boolean', required: false }] },
  { id: 'ai-analysis', name: 'AI Security Analysis', category: 'analysis', description: 'AI-powered security analysis', inputs: [{ name: 'mode', type: 'string', required: true }] },
  { id: 'red-team-ops', name: 'Red Team Operations', category: 'offensive', description: 'Full red team operations', inputs: [] },
  { id: 'hash-cracker', name: 'Hash Cracker', category: 'cracking', description: 'Crack password hashes', inputs: [{ name: 'hash', type: 'string', required: true }] },
  { id: 'wireless-scanner', name: 'Wireless Scanner', category: 'wireless', description: 'Scan wireless networks', inputs: [{ name: 'interface', type: 'string', required: true }] },
  { id: 'wifi-pineapple-sim', name: 'WiFi Pineapple Sim', category: 'wireless', description: 'WiFi Pineapple simulator', inputs: [] },
  { id: 'bluetooth-exploiter', name: 'Bluetooth Exploiter', category: 'wireless', description: 'Bluetooth security testing', inputs: [] },
  { id: 'rfid-nfc-cloner', name: 'RFID/NFC Cloner', category: 'hardware', description: 'RFID/NFC cloning simulation', inputs: [] },
  { id: 'usb-dropper', name: 'USB Dropper', category: 'hardware', description: 'USB attack simulation', inputs: [] },
  { id: 'steganography-suite', name: 'Steganography Suite', category: 'covert', description: 'Steganography tools', inputs: [] },
  { id: 'obfuscation-engine', name: 'Obfuscation Engine', category: 'evasion', description: 'Code obfuscation', inputs: [] },
  { id: 'av-evasion-suite', name: 'AV Evasion Suite', category: 'evasion', description: 'Antivirus evasion', inputs: [] },
  { id: 'backdoor-factory', name: 'Backdoor Factory', category: 'offensive', description: 'Backdoor generation', inputs: [] },
  { id: 'ransomware-simulator', name: 'Ransomware Simulator', category: 'simulation', description: 'Ransomware behavior simulation', inputs: [] },
  { id: 'deepfake-generator', name: 'Deepfake Generator', category: 'social', description: 'Deepfake detection/generation', inputs: [] },
  { id: 'dark-web-scanner', name: 'Dark Web Scanner', category: 'intelligence', description: 'Dark web monitoring', inputs: [] },
  { id: 'crypto-wallet-tracker', name: 'Crypto Wallet Tracker', category: 'crypto', description: 'Cryptocurrency tracking', inputs: [] },
  { id: 'vpn-detector', name: 'VPN/Tunnel Detector', category: 'network', description: 'Detect VPN/tunnel usage', inputs: [] },
  { id: 'dns-tunnel-detector', name: 'DNS Tunnel Detector', category: 'network', description: 'Detect DNS tunneling', inputs: [] },
  { id: 'report-generator', name: 'Report Generator', category: 'utility', description: 'Generate security reports', inputs: [{ name: 'format', type: 'string', required: false }] }
];

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function substituteVariables(template: string, variables: Record<string, any>): string {
  if (!template) return template;
  return template.replace(/\$\{([^}]+)\}/g, (match, path) => {
    const keys = path.split('.');
    let value: any = variables;
    for (const key of keys) {
      if (value === undefined || value === null) return match;
      value = value[key];
    }
    return typeof value === 'object' ? JSON.stringify(value) : String(value ?? match);
  });
}

function evaluateCondition(condition: NonNullable<WorkflowNode['conditionConfig']>, variables: Record<string, any>): boolean {
  const value = substituteVariables(condition.variable, variables);
  const compareValue = String(condition.value);
  
  switch (condition.operator) {
    case 'equals': return value === compareValue;
    case 'not_equals': return value !== compareValue;
    case 'contains': return value.includes(compareValue);
    case 'greater_than': return Number(value) > Number(compareValue);
    case 'less_than': return Number(value) < Number(compareValue);
    case 'exists': return value !== undefined && value !== null && value !== '';
    default: return false;
  }
}

async function executeNode(node: WorkflowNode, variables: Record<string, any>): Promise<ExecutionStepResult> {
  const result: ExecutionStepResult = {
    nodeId: node.id,
    nodeName: node.name,
    status: 'running',
    startTime: new Date().toISOString(),
    logs: []
  };

  try {
    // Substitute variables in config
    const resolvedConfig: Record<string, any> = {};
    for (const [key, value] of Object.entries(node.config)) {
      resolvedConfig[key] = typeof value === 'string' 
        ? substituteVariables(value, variables)
        : JSON.parse(substituteVariables(JSON.stringify(value), variables));
    }

    result.logs.push(`[${new Date().toISOString()}] Executing ${node.name} with config: ${JSON.stringify(resolvedConfig).substring(0, 200)}`);

    // Simulate execution based on node type
    await simulateExecution(node, resolvedConfig);

    // Generate mock output based on tool type
    result.output = generateMockOutput(node);
    
    // Store output in variables for next nodes
    variables[`${node.id}.output`] = result.output;

    result.status = 'success';
    result.endTime = new Date().toISOString();
    result.duration = Date.now() - new Date(result.startTime).getTime();
    result.logs.push(`[${new Date().toISOString()}] Completed ${node.name} successfully`);

  } catch (error: any) {
    result.status = 'failed';
    result.error = error.message || 'Unknown error occurred';
    result.endTime = new Date().toISOString();
    result.duration = Date.now() - new Date(result.startTime).getTime();
    result.logs.push(`[${new Date().toISOString()}] Failed: ${result.error}`);
  }

  return result;
}

async function simulateExecution(node: WorkflowNode, config: Record<string, any>): Promise<void> {
  // Simulate processing time
  const delay = Math.random() * 1000 + 500;
  await new Promise(resolve => setTimeout(resolve, delay));
}

function generateMockOutput(node: WorkflowNode): Record<string, any> {
  switch (node.type) {
    case 'tool':
      switch (node.toolId) {
        case 'port-scanner':
          return { openPorts: [22, 80, 443, 3306], totalPorts: 1000, scannedAt: new Date().toISOString() };
        case 'dns-enumerator':
          return { records: { A: ['192.168.1.1'], MX: ['mail.example.com'], NS: ['ns1.example.com'] } };
        case 'subdomain-scanner':
          return { subdomains: ['api.example.com', 'admin.example.com', 'staging.example.com'], count: 3 };
        case 'web-scanner':
          return { 
            vulnerabilities: [
              { id: 'VULN-001', severity: 'high', title: 'SQL Injection in login form', cvss: 8.1 },
              { id: 'VULN-002', severity: 'medium', title: 'Missing security headers', cvss: 5.3 }
            ], 
            count: 2 
          };
        case 'sqli-scanner':
          return { vulnerable: true, endpoints: ['/login', '/search'], payload: "' OR 1=1--" };
        case 'xss-scanner':
          return { vulnerable: true, vectors: ['reflected', 'stored'], endpoints: ['/comment', '/search'] };
        default:
          return { status: 'completed', timestamp: new Date().toISOString(), message: `${node.name} executed successfully` };
      }
    case 'condition':
      return { evaluated: true, result: true };
    default:
      return { status: 'completed', timestamp: new Date().toISOString() };
  }
}

async function executeWorkflow(workflow: Workflow, triggerType: string, triggeredBy?: string): Promise<ExecutionLog> {
  const executionId = uuidv4();
  const execution: ExecutionLog = {
    id: executionId,
    workflowId: workflow.id,
    workflowName: workflow.name,
    status: 'running',
    startTime: new Date().toISOString(),
    triggerType,
    triggeredBy,
    steps: [],
    variables: { ...workflow.definition.globalVariables }
  };

  activeExecutions.set(executionId, true);
  executionLogs.set(executionId, execution);

  try {
    const { nodes, connections } = workflow.definition;
    const visited = new Set<string>();
    const nodeMap = new Map(nodes.map(n => [n.id, n]));

    // Find starting nodes (nodes with no incoming connections)
    const incomingCounts = new Map<string, number>();
    for (const conn of connections) {
      incomingCounts.set(conn.targetNodeId, (incomingCounts.get(conn.targetNodeId) || 0) + 1);
    }

    const startNodes = nodes.filter(n => !incomingCounts.has(n.id));

    // Execute workflow using topological-like approach
    for (const startNode of startNodes) {
      await executeWorkflowRecursive(startNode, nodeMap, connections, execution, visited, execution.variables);
    }

    execution.status = 'completed';
    execution.finalOutput = { 
      summary: `Completed ${execution.steps.length} steps`,
      successfulSteps: execution.steps.filter(s => s.status === 'success').length,
      failedSteps: execution.steps.filter(s => s.status === 'failed').length
    };

  } catch (error: any) {
    execution.status = 'failed';
    execution.error = error.message || 'Workflow execution failed';
  }

  execution.endTime = new Date().toISOString();
  execution.duration = Date.now() - new Date(execution.startTime).getTime();

  // Update workflow stats
  workflow.lastExecutedAt = execution.endTime;
  workflow.executionCount++;
  workflows.set(workflow.id, workflow);

  activeExecutions.delete(executionId);
  executionLogs.set(executionId, execution);

  return execution;
}

async function executeWorkflowRecursive(
  node: WorkflowNode,
  nodeMap: Map<string, WorkflowNode>,
  connections: WorkflowConnection[],
  execution: ExecutionLog,
  visited: Set<string>,
  variables: Record<string, any>
): Promise<void> {
  if (visited.has(node.id)) return;
  visited.add(node.id);

  // Handle different node types
  if (node.type === 'condition') {
    const stepResult: ExecutionStepResult = {
      nodeId: node.id,
      nodeName: node.name,
      status: 'running',
      startTime: new Date().toISOString(),
      logs: []
    };

    try {
      const shouldTakeTruePath = evaluateCondition(node.conditionConfig!, variables);
      stepResult.output = { result: shouldTakeTruePath, branch: shouldTakeTruePath ? 'true' : 'false' };
      stepResult.status = 'success';
      stepResult.endTime = new Date().toISOString();
      
      // Follow the appropriate path
      const nextNodeId = shouldTakeTruePath ? node.conditionConfig?.truePath : node.conditionConfig?.falsePath;
      if (nextNodeId && nodeMap.has(nextNodeId)) {
        await executeWorkflowRecursive(nodeMap.get(nextNodeId)!, nodeMap, connections, execution, visited, variables);
      }
    } catch (error: any) {
      stepResult.status = 'failed';
      stepResult.error = error.message;
      stepResult.endTime = new Date().toISOString();
    }

    execution.steps.push(stepResult);
    return;
  }

  if (node.type === 'parallel') {
    // Execute all parallel nodes concurrently
    if (node.parallelNodes) {
      const parallelPromises = node.parallelNodes
        .filter(id => nodeMap.has(id))
        .map(id => executeWorkflowRecursive(nodeMap.get(id)!, nodeMap, connections, execution, visited, variables));
      await Promise.all(parallelPromises);
    }
    return;
  }

  // Regular tool execution
  const stepResult = await executeNode(node, variables);
  execution.steps.push(stepResult);

  if (stepResult.status !== 'success') {
    // Handle retry logic
    if (node.retryConfig && stepResult.retryCount === undefined) {
      for (let i = 0; i < node.retryConfig.maxRetries; i++) {
        stepResult.status = 'retrying';
        stepResult.retryCount = i + 1;
        const retryDelay = node.retryConfig.retryDelay * Math.pow(node.retryConfig.backoffMultiplier, i);
        await new Promise(resolve => setTimeout(resolve, retryDelay));
        
        const retryResult = await executeNode(node, variables);
        Object.assign(stepResult, retryResult);
        
        if (retryResult.status === 'success') break;
      }
    }

    if (stepResult.status === 'failed') {
      throw new Error(`Node ${node.name} failed: ${stepResult.error}`);
    }
  }

  // Find and execute next nodes
  const outgoingConnections = connections.filter(c => c.sourceNodeId === node.id);
  for (const conn of outgoingConnections) {
    const nextNode = nodeMap.get(conn.targetNodeId);
    if (nextNode && !visited.has(nextNode.id)) {
      await executeWorkflowRecursive(nextNode, nodeMap, connections, execution, visited, variables);
    }
  }
}

// Initialize some sample workflows
function initializeSampleWorkflows(): void {
  BUILTIN_TEMPLATES.forEach((template, index) => {
    const workflow: Workflow = {
      id: uuidv4(),
      name: template.name,
      description: template.description,
      definition: template.definition as WorkflowDefinition,
      trigger: template.trigger,
      status: index < 3 ? 'active' : 'draft',
      createdAt: new Date(Date.now() - index * 86400000).toISOString(),
      updatedAt: new Date().toISOString(),
      executionCount: Math.floor(Math.random() * 20),
      tags: template.tags,
      icon: template.icon,
      category: template.category
    };
    workflows.set(workflow.id, workflow);
  });
}

// Initialize sample workflows on startup
initializeSampleWorkflows();

// Schedule cron jobs for workflows with schedule triggers
function initializeScheduledRuns(): void {
  workflows.forEach((workflow, id) => {
    if (workflow.trigger.type === 'schedule' && workflow.trigger.schedule) {
      const scheduledRun: ScheduledRun = {
        id: uuidv4(),
        workflowId: id,
        cronExpression: workflow.trigger.schedule,
        nextRun: getNextRunTime(workflow.trigger.schedule),
        enabled: workflow.trigger.enabled,
        createdAt: new Date().toISOString(),
        runHistory: []
      };
      scheduledRuns.set(scheduledRun.id, scheduledRun);

      // Register cron job
      if (workflow.trigger.enabled && cron.validate(workflow.trigger.schedule)) {
        cron.schedule(workflow.trigger.schedule, async () => {
          console.log(`[Scheduler] Executing scheduled workflow: ${workflow.name}`);
          await executeWorkflow(workflow, 'schedule');
          scheduledRun.lastRun = new Date().toISOString();
          scheduledRun.nextRun = getNextRunTime(workflow.trigger.schedule);
        });
      }
    }
  });
}

function getNextRunTime(cronExpression: string): string {
  // Simple approximation - in production use a proper cron parser
  return new Date(Date.now() + 3600000).toISOString();
}

initializeScheduledRuns();

// ============================================================================
// API ROUTES
// ============================================================================

// Health check
app.get('/api/health', (c) => c.json({
  status: 'healthy',
  service: 'SECURITI Workflow Engine',
  version: '1.0.0',
  port: PORT,
  uptime: process.uptime(),
  workflows: workflows.size,
  activeExecutions: activeExecutions.size,
  scheduledJobs: scheduledRuns.size
}));

// Get available tools/actions
app.get('/api/actions/tools', (c) => c.json({
  success: true,
  data: AVAILABLE_TOOLS,
  categories: [...new Set(AVAILABLE_TOOLS.map(t => t.category))]
}));

// List templates
app.get('/api/templates/list', (c) => c.json({
  success: true,
  data: BUILTIN_TEMPLATES.map(t => ({
    id: t.id,
    name: t.name,
    description: t.description,
    icon: t.icon,
    category: t.category,
    tags: t.tags,
    nodeCount: t.definition.nodes.length
  }))
}));

// Import template as workflow
app.post('/api/templates/import', async (c) => {
  const body = await c.req.json();
  const { templateId, customName, customConfig } = body;

  const template = BUILTIN_TEMPLATES.find(t => t.id === templateId);
  if (!template) {
    return c.json({ success: false, error: 'Template not found' }, 404);
  }

  const workflow: Workflow = {
    id: uuidv4(),
    name: customName || template.name,
    description: template.description,
    definition: {
      ...template.definition,
      globalVariables: { ...template.definition.globalVariables, ...customConfig }
    } as WorkflowDefinition,
    trigger: { ...template.trigger },
    status: 'draft',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    executionCount: 0,
    tags: [...template.tags],
    icon: template.icon,
    category: template.category
  };

  workflows.set(workflow.id, workflow);
  return c.json({ success: true, data: workflow });
});

// Create workflow
app.post('/api/workflows/create', async (c) => {
  const body = await c.req.json();
  const { name, description, definition, trigger, tags, icon, category } = body;

  const workflow: Workflow = {
    id: uuidv4(),
    name,
    description: description || '',
    definition: definition || { nodes: [], connections: [], variables: [], globalVariables: {} },
    trigger: trigger || { type: 'manual', enabled: true },
    status: 'draft',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    executionCount: 0,
    tags: tags || [],
    icon,
    category: category || 'custom'
  };

  workflows.set(workflow.id, workflow);
  return c.json({ success: true, data: workflow });
});

// List workflows
app.get('/api/workflows/list', (c) => {
  const { status, category, search } = c.req.query();
  
  let result = Array.from(workflows.values());

  if (status) {
    result = result.filter(w => w.status === status);
  }
  if (category) {
    result = result.filter(w => w.category === category);
  }
  if (search) {
    const searchLower = search.toLowerCase();
    result = result.filter(w => 
      w.name.toLowerCase().includes(searchLower) ||
      w.description.toLowerCase().includes(searchLower) ||
      w.tags.some(t => t.toLowerCase().includes(searchLower))
    );
  }

  return c.json({
    success: true,
    data: result.sort((a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime()),
    total: result.length
  });
});

// Get single workflow
app.get('/api/workflows/:id', (c) => {
  const { id } = c.req.param();
  const workflow = workflows.get(id);
  
  if (!workflow) {
    return c.json({ success: false, error: 'Workflow not found' }, 404);
  }

  return c.json({ success: true, data: workflow });
});

// Update workflow
app.put('/api/workflows/:id', async (c) => {
  const { id } = c.req.param();
  const body = await c.req.json();
  
  const workflow = workflows.get(id);
  if (!workflow) {
    return c.json({ success: false, error: 'Workflow not found' }, 404);
  }

  const updated: Workflow = {
    ...workflow,
    ...body,
    id: workflow.id, // Prevent ID change
    updatedAt: new Date().toISOString()
  };

  workflows.set(id, updated);
  return c.json({ success: true, data: updated });
});

// Delete workflow
app.delete('/api/workflows/:id', (c) => {
  const { id } = c.req.param();
  
  if (!workflows.has(id)) {
    return c.json({ success: false, error: 'Workflow not found' }, 404);
  }

  workflows.delete(id);
  return c.json({ success: true, message: 'Workflow deleted successfully' });
});

// Execute workflow
app.post('/api/workflows/:id/execute', async (c) => {
  const { id } = c.req.param();
  const body = await c.req.json().catch(() => ({}));
  const { variables, triggeredBy } = body;

  const workflow = workflows.get(id);
  if (!workflow) {
    return c.json({ success: false, error: 'Workflow not found' }, 404);
  }

  // Merge provided variables with global variables
  const mergedVariables = {
    ...workflow.definition.globalVariables,
    ...variables
  };

  // Temporarily update variables for this execution
  const originalVars = { ...workflow.definition.globalVariables };
  workflow.definition.globalVariables = mergedVariables;

  try {
    const execution = await executeWorkflow(workflow, 'manual', triggeredBy);
    
    // Restore original variables
    workflow.definition.globalVariables = originalVars;
    
    return c.json({ success: true, data: execution });
  } catch (error: any) {
    workflow.definition.globalVariables = originalVars;
    return c.json({ success: false, error: error.message }, 500);
  }
});

// Schedule workflow
app.post('/api/workflows/:id/schedule', async (c) => {
  const { id } = c.req.param();
  const body = await c.req.json();
  const { schedule, enabled } = body;

  const workflow = workflows.get(id);
  if (!workflow) {
    return c.json({ success: false, error: 'Workflow not found' }, 404);
  }

  workflow.trigger = {
    type: 'schedule',
    schedule: schedule || workflow.trigger.schedule || '0 0 * * *',
    enabled: enabled !== undefined ? enabled : true
  };
  workflow.updatedAt = new Date().toISOString();
  workflows.set(id, workflow);

  // Create or update scheduled run
  const existingSchedule = Array.from(scheduledRuns.values()).find(s => s.workflowId === id);
  if (existingSchedule) {
    existingSchedule.cronExpression = workflow.trigger.schedule!;
    existingSchedule.enabled = workflow.trigger.enabled;
    existingSchedule.nextRun = getNextRunTime(workflow.trigger.schedule!);
  } else {
    const scheduledRun: ScheduledRun = {
      id: uuidv4(),
      workflowId: id,
      cronExpression: workflow.trigger.schedule!,
      nextRun: getNextRunTime(workflow.trigger.schedule!),
      enabled: workflow.trigger.enabled,
      createdAt: new Date().toISOString(),
      runHistory: []
    };
    scheduledRuns.set(scheduledRun.id, scheduledRun);
  }

  return c.json({ success: true, data: workflow });
});

// Get execution history
app.get('/api/workflows/:id/history', (c) => {
  const { id } = c.req.param();
  const { limit = '20', offset = '0' } = c.req.query();

  const history = Array.from(executionLogs.values())
    .filter(log => log.workflowId === id)
    .sort((a, b) => new Date(b.startTime).getTime() - new Date(a.startTime).getTime())
    .slice(Number(offset), Number(offset) + Number(limit));

  return c.json({
    success: true,
    data: history,
    total: history.length
  });
});

// Get all execution history
app.get('/api/executions/list', (c) => {
  const { limit = '50', offset = '0', status } = c.req.query();

  let history = Array.from(executionLogs.values())
    .sort((a, b) => new Date(b.startTime).getTime() - new Date(a.startTime).getTime());

  if (status) {
    history = history.filter(h => h.status === status);
  }

  const paginated = history.slice(Number(offset), Number(offset) + Number(limit));

  return c.json({
    success: true,
    data: paginated,
    total: history.length
  });
});

// Get single execution details
app.get('/api/executions/:id', (c) => {
  const { id } = c.req.param();
  const execution = executionLogs.get(id);

  if (!execution) {
    return c.json({ success: false, error: 'Execution not found' }, 404);
  }

  return c.json({ success: true, data: execution });
});

// Cancel running execution
app.post('/api/executions/:id/cancel', (c) => {
  const { id } = c.req.param();

  if (!activeExecutions.has(id)) {
    return c.json({ success: false, error: 'Execution not running or not found' }, 404);
  }

  activeExecutions.delete(id);
  const execution = executionLogs.get(id);
  if (execution) {
    execution.status = 'cancelled';
    execution.endTime = new Date().toISOString();
    executionLogs.set(id, execution);
  }

  return c.json({ success: true, message: 'Execution cancelled' });
});

// Re-run execution
app.post('/api/executions/:id/rerun', async (c) => {
  const { id } = c.req.param();
  const execution = executionLogs.get(id);

  if (!execution) {
    return c.json({ success: false, error: 'Execution not found' }, 404);
  }

  const workflow = workflows.get(execution.workflowId);
  if (!workflow) {
    return c.json({ success: false, error: 'Associated workflow not found' }, 404);
  }

  const newExecution = await executeWorkflow(workflow, 'rerun', `Re-run of ${id}`);
  return c.json({ success: true, data: newExecution });
});

// Webhook trigger
app.post('/api/webhook/:secret', async (c) => {
  const { secret } = c.req.param();
  const body = await c.req.json().catch(() => ({}));

  const workflowIds = webhookListeners.get(secret) || [];
  const results = [];

  for (const workflowId of workflowIds) {
    const workflow = workflows.get(workflowId);
    if (workflow && workflow.trigger.enabled) {
      const execution = await executeWorkflow(workflow, 'webhook', JSON.stringify(body));
      results.push(execution);
    }
  }

  return c.json({ success: true, data: results, triggered: results.length });
});

// Register webhook listener
app.post('/api/webhook/register', async (c) => {
  const body = await c.req.json();
  const { workflowId, secret } = body;

  const webhookSecret = secret || uuidv4();
  
  if (!webhookListeners.has(webhookSecret)) {
    webhookListeners.set(webhookSecret, []);
  }
  webhookListeners.get(webhookSecret)!.push(workflowId);

  return c.json({ 
    success: true, 
    data: { 
      webhookUrl: `/api/webhook/${webhookSecret}`,
      secret: webhookSecret 
    } 
  });
});

// Get scheduled runs
app.get('/api/schedules/list', (c) => {
  const schedules = Array.from(scheduledRuns.values());
  return c.json({ success: true, data: schedules, total: schedules.length });
});

// Update schedule
app.put('/api/schedules/:id', async (c) => {
  const { id } = c.req.param();
  const body = await c.req.json();

  const schedule = scheduledRuns.get(id);
  if (!schedule) {
    return c.json({ success: false, error: 'Schedule not found' }, 404);
  }

  const updated = { ...schedule, ...body, id };
  scheduledRuns.set(id, updated);
  return c.json({ success: true, data: updated });
});

// Delete schedule
app.delete('/api/schedules/:id', (c) => {
  const { id } = c.req.param();
  
  if (!scheduledRuns.has(id)) {
    return c.json({ success: false, error: 'Schedule not found' }, 404);
  }

  scheduledRuns.delete(id);
  return c.json({ success: true, message: 'Schedule deleted' });
});

// Get workflow statistics
app.get('/api/stats', (c) => {
  const allWorkflows = Array.from(workflows.values());
  const allExecutions = Array.from(executionLogs.values());

  const stats = {
    totalWorkflows: allWorkflows.length,
    activeWorkflows: allWorkflows.filter(w => w.status === 'active').length,
    draftWorkflows: allWorkflows.filter(w => w.status === 'draft').length,
    totalExecutions: allExecutions.length,
    successfulExecutions: allExecutions.filter(e => e.status === 'completed').length,
    failedExecutions: allExecutions.filter(e => e.status === 'failed').length,
    averageExecutionTime: allExecutions.length > 0 
      ? allExecutions.reduce((sum, e) => sum + (e.duration || 0), 0) / allExecutions.length 
      : 0,
    executionsByCategory: {} as Record<string, number>,
    executionsByStatus: {
      completed: allExecutions.filter(e => e.status === 'completed').length,
      failed: allExecutions.filter(e => e.status === 'failed').length,
      running: allExecutions.filter(e => e.status === 'running').length,
      cancelled: allExecutions.filter(e => e.status === 'cancelled').length
    },
    popularTools: {} as Record<string, number>
  };

  // Calculate category breakdown
  allWorkflows.forEach(w => {
    stats.executionsByCategory[w.category] = (stats.executionsByCategory[w.category] || 0) + w.executionCount;
  });

  // Calculate popular tools
  allWorkflows.forEach(w => {
    w.definition.nodes.forEach(n => {
      if (n.toolId) {
        stats.popularTools[n.toolId] = (stats.popularTools[n.toolId] || 0) + 1;
      }
    });
  });

  return c.json({ success: true, data: stats });
});

// Duplicate workflow
app.post('/api/workflows/:id/duplicate', (c) => {
  const { id } = c.req.param();
  const workflow = workflows.get(id);

  if (!workflow) {
    return c.json({ success: false, error: 'Workflow not found' }, 404);
  }

  const duplicated: Workflow = {
    ...JSON.parse(JSON.stringify(workflow)),
    id: uuidv4(),
    name: `${workflow.name} (Copy)`,
    status: 'draft',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    lastExecutedAt: undefined,
    executionCount: 0
  };

  workflows.set(duplicated.id, duplicated);
  return c.json({ success: true, data: duplicated });
});

// Export workflow
app.get('/api/workflows/:id/export', (c) => {
  const { id } = c.req.param();
  const workflow = workflows.get(id);

  if (!workflow) {
    return c.json({ success: false, error: 'Workflow not found' }, 404);
  }

  return c.json({
    success: true,
    data: {
      exportedAt: new Date().toISOString(),
      version: '1.0.0',
      workflow
    }
  });
});

// Import workflow
app.post('/api/workflows/import', async (c) => {
  const body = await c.req.json();
  const { workflow: importedWorkflow } = body;

  if (!importedWorkflow) {
    return c.json({ success: false, error: 'No workflow data provided' }, 400);
  }

  const workflow: Workflow = {
    ...importedWorkflow,
    id: uuidv4(), // Generate new ID
    name: importedWorkflow.name || 'Imported Workflow',
    status: 'draft',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    executionCount: 0
  };

  workflows.set(workflow.id, workflow);
  return c.json({ success: true, data: workflow });
});

// Bulk operations
app.post('/api/workflows/bulk/delete', async (c) => {
  const body = await c.req.json();
  const { ids } = body;

  if (!Array.isArray(ids)) {
    return c.json({ success: false, error: 'IDs must be an array' }, 400);
  }

  ids.forEach((id: string) => workflows.delete(id));
  return c.json({ success: true, deleted: ids.length });
});

app.post('/api/workflows/bulk/status', async (c) => {
  const body = await c.req.json();
  const { ids, status } = body;

  if (!Array.isArray(ids) || !status) {
    return c.json({ success: false, error: 'Invalid parameters' }, 400);
  }

  ids.forEach((id: string) => {
    const workflow = workflows.get(id);
    if (workflow) {
      workflow.status = status;
      workflow.updatedAt = new Date().toISOString();
      workflows.set(id, workflow);
    }
  });

  return c.json({ success: true, updated: ids.length });
});

// ============================================================================
// START SERVER
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🔧 SECURITI WORKFLOW AUTOMATION ENGINE                      ║
║   ─────────────────────────────────────────                   ║
║   Port: ${PORT}                                                  ║
║   Status: Ready                                               ║
║   Workflows: ${workflows.size} loaded                                    ║
║   Templates: ${BUILTIN_TEMPLATES.length} available                                ║
║   Tools: ${AVAILABLE_TOOLS.length} integrated                                   ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);

serve({ fetch: app.fetch, port: PORT }, (info) => {
  console.log(`🚀 Workflow Engine running at http://localhost:${info.port}`);
});
