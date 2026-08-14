/**
 * Attack Paths API Route
 * 
 * Provides endpoints for:
 * - GET: Retrieve computed attack paths
 * - POST: Calculate new attack paths from asset data
 * 
 * @SECURITI Enterprise Security Audit Platform
 */

import { NextRequest, NextResponse } from 'next/server';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface AssetNode {
  id: string;
  name: string;
  type: string;
  riskLevel: 'critical' | 'high' | 'medium' | 'low' | 'info' | 'secure';
  position: { x: number; y: number };
  ip?: string;
  os?: string;
  services?: string[];
  vulnerabilities?: number;
  cvssScore?: number;
}

interface AttackEdge {
  id: string;
  source: string;
  target: string;
  vector: string;
  probability: number;
  exploitAvailable: boolean;
  techniques?: string[];
}

interface AttackPathStep {
  stepNumber: number;
  nodeId: string;
  edgeId?: string;
  action: string;
  technique: string;
  tactic: string;
  probability: number;
}

interface AttackPath {
  id: string;
  name: string;
  nodes: string[];
  edges: string[];
  totalProbability: number;
  steps: AttackPathStep[];
  estimatedTime: string;
  blastRadius: number;
  criticalAssetsAffected: string[];
}

interface PathCalculationParams {
  startNode?: string;
  targetNodes?: string[];
  maxDepth?: number;
  includeLateralMovement?: boolean;
  includePrivilegeEscalation?: boolean;
  options?: Record<string, unknown>;
}

// ============================================================================
// MOCK DATA - Enterprise Network Topology
// ============================================================================

const mockNodes: AssetNode[] = [
  { id: 'internet', name: 'Internet', type: 'cloud', riskLevel: 'info', position: { x: 400, y: 50 } },
  { id: 'firewall-ext', name: 'FW-EXT-01', type: 'firewall', riskLevel: 'medium', position: { x: 400, y: 140 }, ip: '203.0.113.10', services: ['Firewall', 'NAT', 'IDS'], vulnerabilities: 2, cvssScore: 5.5 },
  { id: 'dmz-web', name: 'WEB-DMZ-01', type: 'web-server', riskLevel: 'high', position: { x: 250, y: 240 }, ip: '192.168.1.10', os: 'Ubuntu 20.04 LTS', services: ['Apache 2.4.41', 'PHP 7.4'], vulnerabilities: 12, cvssScore: 7.8 },
  { id: 'dmz-mail', name: 'MAIL-DMZ-01', type: 'mail-server', riskLevel: 'high', position: { x: 550, y: 240 }, ip: '192.168.1.20', os: 'Windows Server 2019', services: ['Exchange 2019'], vulnerabilities: 8, cvssScore: 7.2 },
  { id: 'firewall-int', name: 'FW-INT-01', type: 'firewall', riskLevel: 'low', position: { x: 400, y: 340 }, ip: '192.168.2.1', services: ['Firewall', 'ACL'], vulnerabilities: 1, cvssScore: 3.5 },
  { id: 'router-core', name: 'RTR-CORE-01', type: 'router', riskLevel: 'low', position: { x: 400, y: 430 }, ip: '192.168.2.254', services: ['OSPF', 'BGP'], vulnerabilities: 3, cvssScore: 6.1 },
  { id: 'dc-primary', name: 'DC-CORP-01', type: 'domain-controller', riskLevel: 'critical', position: { x: 200, y: 530 }, ip: '10.0.0.10', os: 'Windows Server 2022', services: ['Active Directory', 'DNS', 'Kerberos'], vulnerabilities: 5, cvssScore: 9.8 },
  { id: 'dc-secondary', name: 'DC-CORP-02', type: 'domain-controller', riskLevel: 'high', position: { x: 350, y: 530 }, ip: '10.0.0.11', os: 'Windows Server 2022', services: ['Active Directory', 'DNS'], vulnerabilities: 4, cvssScore: 9.8 },
  { id: 'db-primary', name: 'DB-PROD-01', type: 'database', riskLevel: 'critical', position: { x: 550, y: 530 }, ip: '10.0.1.10', os: 'RHEL 8', services: ['PostgreSQL 14'], vulnerabilities: 6, cvssScore: 9.1 },
  { id: 'db-backup', name: 'DB-BACKUP-01', type: 'database', riskLevel: 'high', position: { x: 700, y: 530 }, ip: '10.0.1.11', os: 'RHEL 8', services: ['PostgreSQL 14'], vulnerabilities: 4, cvssScore: 7.5 },
  { id: 'app-server-1', name: 'APP-SRV-01', type: 'server', riskLevel: 'high', position: { x: 150, y: 650 }, ip: '10.0.2.10', os: 'Windows Server 2019', services: ['IIS 10', '.NET Framework'], vulnerabilities: 15, cvssScore: 7.8 },
  { id: 'app-server-2', name: 'APP-SRV-02', type: 'server', riskLevel: 'medium', position: { x: 300, y: 650 }, ip: '10.0.2.11', os: 'Windows Server 2022', services: ['IIS 10', '.NET Core'], vulnerabilities: 8, cvssScore: 6.5 },
  { id: 'ws-hr-01', name: 'WS-HR-001', type: 'workstation', riskLevel: 'medium', position: { x: 500, y: 650 }, ip: '10.0.3.100', os: 'Windows 11 Pro', services: ['Office 365', 'Chrome'], vulnerabilities: 18, cvssScore: 5.2 },
  { id: 'ws-dev-01', name: 'WS-DEV-001', type: 'workstation', riskLevel: 'high', position: { x: 650, y: 650 }, ip: '10.0.3.101', os: 'Windows 11 Pro', services: ['VS Code', 'Git', 'Docker'], vulnerabilities: 22, cvssScore: 7.4 },
  { id: 'vpn-gateway', name: 'VPN-GW-01', type: 'vpn', riskLevel: 'high', position: { x: 700, y: 340 }, ip: '203.0.113.20', services: ['OpenVPN', '2FA'], vulnerabilities: 4, cvssScore: 6.8 },
  { id: 'iot-sensor', name: 'IOT-SENSOR-01', type: 'iot', riskLevel: 'critical', position: { x: 100, y: 430 }, ip: '192.168.10.50', services: ['Modbus', 'SNMP'], vulnerabilities: 28, cvssScore: 9.8 },
];

const mockEdges: AttackEdge[] = [
  { id: 'e-int-fw', source: 'internet', target: 'firewall-ext', vector: 'network', probability: 1.0, exploitAvailable: true, techniques: ['T1190', 'T1078'] },
  { id: 'e-fw-web', source: 'firewall-ext', target: 'dmz-web', vector: 'network', probability: 0.85, exploitAvailable: true, techniques: ['T1190', 'T1111'] },
  { id: 'e-fw-mail', source: 'firewall-ext', target: 'dmz-mail', vector: 'phishing', probability: 0.75, exploitAvailable: true, techniques: ['T1566', 'T1534'] },
  { id: 'e-web-fwint', source: 'dmz-web', target: 'firewall-int', vector: 'exploit', probability: 0.65, exploitAvailable: true, techniques: ['T1190', 'T1505'] },
  { id: 'e-vpn-fwint', source: 'vpn-gateway', target: 'firewall-int', vector: 'credential-theft', probability: 0.55, exploitAvailable: true, techniques: ['T1078', 'T1110'] },
  { id: 'e-fwint-router', source: 'firewall-int', target: 'router-core', vector: 'network', probability: 0.90, exploitAvailable: false, techniques: ['T1048'] },
  { id: 'e-router-dc1', source: 'router-core', target: 'dc-primary', vector: 'lateral-movement', probability: 0.70, exploitAvailable: true, techniques: ['T1021', 'T1087'] },
  { id: 'e-router-dc2', source: 'router-core', target: 'dc-secondary', vector: 'lateral-movement', probability: 0.65, exploitAvailable: true, techniques: ['T1021', 'T1087'] },
  { id: 'e-router-db', source: 'router-core', target: 'db-primary', vector: 'network', probability: 0.60, exploitAvailable: true, techniques: ['T1048', 'T1188'] },
  { id: 'e-db1-db2', source: 'db-primary', target: 'db-backup', vector: 'network', probability: 0.85, exploitAvailable: true, techniques: ['T1048'] },
  { id: 'e-dc1-app1', source: 'dc-primary', target: 'app-server-1', vector: 'privilege-escalation', probability: 0.75, exploitAvailable: true, techniques: ['T1068', 'T1078'] },
  { id: 'e-app1-ws', source: 'app-server-1', target: 'ws-hr-01', vector: 'lateral-movement', probability: 0.55, exploitAvailable: true, techniques: ['T1021', 'T1021.002'] },
  { id: 'e-dc1-dev', source: 'dc-primary', target: 'ws-dev-01', vector: 'credential-theft', probability: 0.65, exploitAvailable: true, techniques: ['T1558', 'T1110'] },
  { id: 'e-dev-db', source: 'ws-dev-01', target: 'db-primary', vector: 'data-exfiltration', probability: 0.45, exploitAvailable: true, techniques: ['T1005', 'T1048'] },
  { id: 'e-iot-router', source: 'iot-sensor', target: 'router-core', vector: 'network', probability: 0.80, exploitAvailable: true, techniques: ['T0865', 'T0890'] },
  { id: 'e-app2-db', source: 'app-server-2', target: 'db-primary', vector: 'network', probability: 0.75, exploitAvailable: true, techniques: ['T1188', 'T1005'] },
];

const mockPaths: AttackPath[] = [
  {
    id: 'path-1',
    name: 'Web Exploitation Chain',
    nodes: ['internet', 'firewall-ext', 'dmz-web', 'firewall-int', 'router-core', 'dc-primary', 'db-primary'],
    edges: ['e-int-fw', 'e-fw-web', 'e-web-fwint', 'e-fwint-router', 'e-router-dc1', 'e-dc1-app1', 'e-dev-db'],
    totalProbability: 0.089,
    estimatedTime: '4-8 hours',
    blastRadius: 12,
    criticalAssetsAffected: ['dc-primary', 'db-primary'],
    steps: [
      { stepNumber: 1, nodeId: 'internet', action: 'Initial Access', technique: 'T1190', tactic: 'Initial Access', probability: 1.0 },
      { stepNumber: 2, nodeId: 'firewall-ext', edgeId: 'e-int-fw', action: 'Bypass perimeter firewall', technique: 'T1190', tactic: 'Initial Access', probability: 0.95 },
      { stepNumber: 3, nodeId: 'dmz-web', edgeId: 'e-fw-web', action: 'Exploit web vulnerability (CVE-2024-1234)', technique: 'T1190', tactic: 'Initial Access', probability: 0.85 },
      { stepNumber: 4, nodeId: 'firewall-int', edgeId: 'e-web-fwint', action: 'Pivot through web shell', technique: 'T1505', tactic: 'Persistence', probability: 0.65 },
      { stepNumber: 5, nodeId: 'router-core', edgeId: 'e-fwint-router', action: 'Access core network', technique: 'T1021', tactic: 'Lateral Movement', probability: 0.60 },
      { stepNumber: 6, nodeId: 'dc-primary', edgeId: 'e-router-dc1', action: 'Enumerate AD, dump credentials', technique: 'T1087', tactic: 'Credential Access', probability: 0.50 },
      { stepNumber: 7, nodeId: 'db-primary', edgeId: 'e-dev-db', action: 'Exfiltrate PII database', technique: 'T1048', tactic: 'Exfiltration', probability: 0.35 },
    ],
  },
  {
    id: 'path-2',
    name: 'Phishing → Credential Theft',
    nodes: ['internet', 'firewall-ext', 'dmz-mail', 'ws-dev-01', 'dc-primary', 'db-primary'],
    edges: ['e-int-fw', 'e-fw-mail', 'e-dc1-dev', 'e-dev-db'],
    totalProbability: 0.142,
    estimatedTime: '2-6 hours',
    blastRadius: 8,
    criticalAssetsAffected: ['dc-primary', 'db-primary'],
    steps: [
      { stepNumber: 1, nodeId: 'internet', action: 'Spear phishing email', technique: 'T1566', tactic: 'Initial Access', probability: 0.75 },
      { stepNumber: 2, nodeId: 'firewall-ext', edgeId: 'e-int-fw', action: 'Email delivered', technique: 'T1566.001', tactic: 'Initial Access', probability: 0.72 },
      { stepNumber: 3, nodeId: 'dmz-mail', edgeId: 'e-fw-mail', action: 'Malicious attachment executed', technique: 'T1566.001', tactic: 'Execution', probability: 0.65 },
      { stepNumber: 4, nodeId: 'ws-dev-01', action: 'Credential harvesting malware', technique: 'T1110', tactic: 'Credential Access', probability: 0.55 },
      { stepNumber: 5, nodeId: 'dc-primary', edgeId: 'e-dc1-dev', action: 'Pass-the-hash to DC', technique: 'T1558', tactic: 'Lateral Movement', probability: 0.48 },
      { stepNumber: 6, nodeId: 'db-primary', edgeId: 'e-dev-db', action: 'Database access with stolen creds', technique: 'T1005', tactic: 'Collection', probability: 0.38 },
    ],
  },
  {
    id: 'path-3',
    name: 'VPN Compromise Path',
    nodes: ['internet', 'vpn-gateway', 'firewall-int', 'router-core', 'dc-primary', 'app-server-1', 'ws-hr-01'],
    edges: ['e-vpn-fwint', 'e-fwint-router', 'e-router-dc1', 'e-dc1-app1', 'e-app1-ws'],
    totalProbability: 0.098,
    estimatedTime: '6-12 hours',
    blastRadius: 15,
    criticalAssetsAffected: ['dc-primary'],
    steps: [
      { stepNumber: 1, nodeId: 'internet', action: 'Stolen VPN credentials', technique: 'T1078', tactic: 'Initial Access', probability: 0.60 },
      { stepNumber: 2, nodeId: 'vpn-gateway', action: 'VPN authentication bypass', technique: 'T1078.004', tactic: 'Initial Access', probability: 0.55 },
      { stepNumber: 3, nodeId: 'firewall-int', edgeId: 'e-vpn-fwint', action: 'Establish internal tunnel', technique: 'T1090', tactic: 'Command & Control', probability: 0.52 },
      { stepNumber: 4, nodeId: 'router-core', edgeId: 'e-fwint-router', action: 'Network reconnaissance', technique: 'T1046', tactic: 'Discovery', probability: 0.48 },
      { stepNumber: 5, nodeId: 'dc-primary', edgeId: 'e-router-dc1', action: 'Domain enumeration', technique: 'T1018', tactic: 'Discovery', probability: 0.42 },
      { stepNumber: 6, nodeId: 'app-server-1', edgeId: 'e-dc1-app1', action: 'Deploy ransomware payload', technique: 'T1486', tactic: 'Impact', probability: 0.38 },
      { stepNumber: 7, nodeId: 'ws-hr-01', edgeId: 'e-app1-ws', action: 'Lateral spread via SMB', technique: 'T1021.002', tactic: 'Lateral Movement', probability: 0.32 },
    ],
  },
  {
    id: 'path-4',
    name: 'IoT Pivot to Critical Assets',
    nodes: ['internet', 'iot-sensor', 'router-core', 'dc-primary', 'db-primary'],
    edges: ['e-iot-router', 'e-router-dc1', 'e-dev-db'],
    totalProbability: 0.176,
    estimatedTime: '1-3 hours',
    blastRadius: 10,
    criticalAssetsAffected: ['dc-primary', 'db-primary'],
    steps: [
      { stepNumber: 1, nodeId: 'internet', action: 'IoT firmware exploit', technique: 'T0865', tactic: 'Initial Access', probability: 0.82 },
      { stepNumber: 2, nodeId: 'iot-sensor', action: 'Root access on unpatched device', technique: 'T0865', tactic: 'Execution', probability: 0.78 },
      { stepNumber: 3, nodeId: 'router-core', edgeId: 'e-iot-router', action: 'Pivot to corporate network', technique: 'T0890', tactic: 'Lateral Movement', probability: 0.68 },
      { stepNumber: 4, nodeId: 'dc-primary', edgeId: 'e-router-dc1', action: 'Sniff LDAP credentials', technique: 'T1040', tactic: 'Credential Access', probability: 0.55 },
      { stepNumber: 5, nodeId: 'db-primary', edgeId: 'e-dev-db', action: 'Full database compromise', technique: 'T1005', tactic: 'Collection', probability: 0.42 },
    ],
  },
];

// ============================================================================
// PATH CALCULATION ALGORITHMS (Simplified for demo)
// ============================================================================

/**
 * Dijkstra-like algorithm for finding shortest attack path
 */
function findShortestPath(
  startNode: string,
  targetNode: string,
  edges: AttackEdge[]
): { path: string[]; probability: number } | null {
  const graph = new Map<string, Array<{ node: string; edge: AttackEdge; prob: number }>>();
  
  // Build adjacency list
  edges.forEach(edge => {
    if (!graph.has(edge.source)) graph.set(edge.source, []);
    if (!graph.has(edge.target)) graph.set(edge.target, []);
    graph.get(edge.source)!.push({ node: edge.target, edge, prob: edge.probability });
  });
  
  // Priority queue implementation (simplified)
  const distances = new Map<string, number>();
  const previous = new Map<string, { node: string; edge: AttackEdge } | null>();
  const visited = new Set<string>();
  
  // Initialize
  mockNodes.forEach(node => {
    distances.set(node.id, node.id === startNode ? 0 : Infinity);
    previous.set(node.id, null);
  });
  
  let current = startNode;
  
  while (current && !visited.has(current)) {
    visited.add(current);
    
    const neighbors = graph.get(current) || [];
    for (const { node, edge, prob } of neighbors) {
      if (visited.has(node)) continue;
      
      // Use negative log probability as "distance" (lower = better)
      const newDist = (distances.get(current) || 0) - Math.log(prob + 0.001);
      
      if (newDist < (distances.get(node) || Infinity)) {
        distances.set(node, newDist);
        previous.set(node, { node: current, edge });
      }
    }
    
    // Find unvisited node with minimum distance
    let minDist = Infinity;
    let nextNode: string | null = null;
    
    for (const [node, dist] of distances) {
      if (!visited.has(node) && dist < minDist) {
        minDist = dist;
        nextNode = node;
      }
    }
    
    current = nextNode!;
  }
  
  // Reconstruct path
  if ((distances.get(targetNode) || Infinity) === Infinity) return null;
  
  const path: string[] = [];
  const pathEdges: string[] = [];
  let node: string | undefined = targetNode;
  
  while (node) {
    path.unshift(node);
    const prev = previous.get(node);
    if (prev?.edge) pathEdges.unshift(prev.edge.id);
    node = prev?.node;
  }
  
  // Calculate total probability
  let totalProb = 1;
  pathEdges.forEach(edgeId => {
    const edge = edges.find(e => e.id === edgeId);
    if (edge) totalProb *= edge.probability;
  });
  
  return { path, probability: totalProb };
}

/**
 * Calculate blast radius for a given compromised node
 */
function calculateBlastRadius(
  compromisedNodeId: string,
  edges: AttackEdge[],
  maxHops: number = 3
): { affectedNodes: string[]; distance: number }[] {
  const result: { affectedNodes: string[]; distance: number }[] = [];
  const visited = new Set<string>([compromisedNodeId]);
  const queue: Array<{ node: string; dist: number }> = [{ node: compromisedNodeId, dist: 0 }];
  
  while (queue.length > 0) {
    const { node, dist } = queue.shift()!;
    
    if (dist > 0 && dist <= maxHops) {
      result.push({ affectedNodes: [node], distance: dist });
    }
    
    if (dist < maxHops) {
      edges
        .filter(e => e.source === node || e.target === node)
        .forEach(edge => {
          const neighbor = edge.source === node ? edge.target : edge.source;
          if (!visited.has(neighbor)) {
            visited.add(neighbor);
            queue.push({ node: neighbor, dist: dist + 1 });
          }
        });
    }
  }
  
  return result;
}

/**
 * Identify key pivot points in the network
 */
function identifyPivotPoints(edges: AttackEdge[]): string[] {
  const betweenness = new Map<string, number>();
  
  // Calculate simple betweenness centrality
  edges.forEach(edge => {
    betweenness.set(edge.source, (betweenness.get(edge.source) || 0) + 1);
    betweenness.set(edge.target, (betweenness.get(edge.target) || 0) + 1);
  });
  
  // Sort by betweenness and return top pivot points
  return Array.from(betweenness.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([node]) => node);
}

// ============================================================================
// API HANDLERS
// ============================================================================

/**
 * GET /api/attack-paths
 * 
 * Query Parameters:
 * - format: 'full' | 'summary' | 'nodes-only' | 'edges-only'
 * - riskLevel: Filter by risk level
 * - includeMetrics: Include calculated metrics
 */
export async function GET(request: NextRequest) {
  try {
    const searchParams = request.nextUrl.searchParams;
    const format = searchParams.get('format') || 'full';
    const riskLevel = searchParams.get('riskLevel');
    const includeMetrics = searchParams.get('includeMetrics') === 'true';
    
    // Filter nodes by risk level if specified
    let filteredNodes = mockNodes;
    if (riskLevel && riskLevel !== 'all') {
      filteredNodes = mockNodes.filter(n => n.riskLevel === riskLevel);
    }
    
    // Calculate additional metrics if requested
    let metrics: Record<string, unknown> | null = null;
    if (includeMetrics) {
      const pivotPoints = identifyPivotPoints(mockEdges);
      const criticalNodes = mockNodes.filter(n => n.riskLevel === 'critical');
      
      metrics = {
        totalNodes: mockNodes.length,
        totalEdges: mockEdges.length,
        totalPaths: mockPaths.length,
        criticalAssets: criticalNodes.length,
        highRiskAssets: mockNodes.filter(n => n.riskLevel === 'high').length,
        averageCvss: mockNodes.reduce((sum, n) => sum + (n.cvssScore || 0), 0) / mockNodes.length,
        totalVulnerabilities: mockNodes.reduce((sum, n) => sum + (n.vulnerabilities || 0), 0),
        pivotPoints: pivotPoints.map(id => mockNodes.find(n => n.id === id)?.name || id),
        mostLikelyAttackPath: mockPaths.sort((a, b) => b.totalProbability - a.totalProbability)[0],
        fastestAttackPath: mockPaths.sort((a, b) => parseInt(a.estimatedTime) - parseInt(b.estimatedTime))[0],
        highestImpactPath: mockPaths.sort((a, b) => b.blastRadius - a.blastRadius)[0],
      };
    }
    
    // Format response based on requested format
    switch (format) {
      case 'summary':
        return NextResponse.json({
          success: true,
          data: {
            nodeCount: filteredNodes.length,
            edgeCount: mockEdges.length,
            pathCount: mockPaths.length,
            paths: mockPaths.map(p => ({
              id: p.id,
              name: p.name,
              totalProbability: p.totalProbability,
              estimatedTime: p.estimatedTime,
              blastRadius: p.blastRadius,
              nodeCount: p.nodes.length,
            })),
            ...(metrics && { metrics }),
          },
        });
        
      case 'nodes-only':
        return NextResponse.json({
          success: true,
          data: { nodes: filteredNodes },
        });
        
      case 'edges-only':
        return NextResponse.json({
          success: true,
          data: { edges: mockEdges },
        });
        
      case 'full':
      default:
        return NextResponse.json({
          success: true,
          data: {
            nodes: filteredNodes,
            edges: mockEdges,
            paths: mockPaths,
            ...(metrics && { metrics }),
          },
          metadata: {
            generatedAt: new Date().toISOString(),
            version: '1.0.0',
            source: 'SECURITI Attack Path Engine',
          },
        });
    }
  } catch (error) {
    console.error('Error fetching attack paths:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch attack paths' },
      { status: 500 }
    );
  }
}

/**
 * POST /api/attack-paths
 * 
 * Body:
 * - startNode: Starting point for path calculation
 * - targetNodes: Target assets to reach
 * - customNodes: Optional custom asset list
 * - customEdges: Optional custom edge list
 * - options: Calculation options
 */
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const {
      startNode = 'internet',
      targetNodes,
      customNodes,
      customEdges,
      options = {},
    }: PathCalculationParams & {
      customNodes?: AssetNode[];
      customEdges?: AttackEdge[];
    } = body;
    
    // Use provided or default data
    const nodes = customNodes || mockNodes;
    const edges = customEdges || mockEdges;
    
    // Determine targets (default to all critical assets)
    const targets = targetNodes || nodes
      .filter(n => n.riskLevel === 'critical')
      .map(n => n.id);
    
    // Calculate paths to each target
    const calculatedPaths: AttackPath[] = [];
    
    for (const target of targets) {
      const result = findShortestPath(startNode, target, edges);
      
      if (result) {
        // Generate steps for this path
        const steps: AttackPathStep[] = result.path.map((nodeId, idx) => ({
          stepNumber: idx + 1,
          nodeId,
          edgeId: idx > 0 ? edges.find(e => 
            e.source === result.path[idx - 1] && e.target === nodeId
          )?.id : undefined,
          action: idx === 0 ? 'Initial access' : idx === result.path.length - 1 ? 'Target compromise' : `Move to ${nodes.find(n => n.id === nodeId)?.name || nodeId}`,
          technique: idx === 0 ? 'T1078' : 'T1021',
          tactic: idx === 0 ? 'Initial Access' : 'Lateral Movement',
          probability: 1 - (idx / result.path.length) * 0.5,
        }));
        
        // Calculate blast radius
        const blastResult = calculateBlastRadius(target, edges);
        
        calculatedPaths.push({
          id: `calc-${Date.now()}-${target}`,
          name: `Path to ${nodes.find(n => n.id === target)?.name || target}`,
          nodes: result.path,
          edges: [],
          totalProbability: result.probability,
          steps,
          estimatedTime: `${result.path.length * 45}-${result.path.length * 90} minutes`,
          blastRadius: blastResult.length,
          criticalAssetsAffected: result.path.filter(id => 
            nodes.find(n => n.id === id)?.riskLevel === 'critical'
          ),
        });
      }
    }
    
    // Sort by probability (most likely first)
    calculatedPaths.sort((a, b) => b.totalProbability - a.totalProbability);
    
    // Return calculation results
    return NextResponse.json({
      success: true,
      data: {
        paths: calculatedPaths,
        calculation: {
          startNode,
          targetNodes: targets,
          timestamp: new Date().toISOString(),
          algorithm: 'Dijkstra with probability weights',
          options,
        },
        summary: {
          pathsFound: calculatedPaths.length,
          highestRiskPath: calculatedPaths[0]?.name || 'None',
          avgProbability: calculatedPaths.reduce((s, p) => s + p.totalProbability, 0) / Math.max(calculatedPaths.length, 1),
          avgBlastRadius: calculatedPaths.reduce((s, p) => s + p.blastRadius, 0) / Math.max(calculatedPaths.length, 1),
        },
      },
    });
  } catch (error) {
    console.error('Error calculating attack paths:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to calculate attack paths' },
      { status: 500 }
    );
  }
}
