/**
 * ============================================================================
 * NATIVE ATTACK PATH MAPPER ENGINE
 * ============================================================================
 * 
 * 100% Self-Contained Implementation
 * Purpose: Correlate network findings and web vulnerabilities to map attack chains
 * 
 * Features:
 * - Graph-based attack path analysis
 * - Asset vulnerability correlation
 * - Attack chain identification (e.g., Open Port -> Default Creds -> RCE)
 - Risk scoring based on path criticality
 - MITRE ATT&CK framework mapping
 - Visual graph data generation for frontend rendering
 * 
 * Author: Enterprise Security Audit Platform
 * Version: 1.0.0
 * ============================================================================
 */

import { EventEmitter } from 'events';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

/** Represents a discovered asset in the target network */
export interface AssetNode {
  id: string;
  ipAddress?: string;
  hostname?: string;
  assetType: 'host' | 'subdomain' | 'url' | 'network_zone';
  osGuess?: string;
  
  // Discovered services
  services: ServiceInfo[];
  
  // Vulnerabilities found
  vulnerabilities: VulnerabilitySummary[];
  
  // Computed risk score
  riskScore: number;
  
  // Position for visualization
  position?: { x: number; y: number };
}

export interface ServiceInfo {
  port: number;
  protocol: 'tcp' | 'udp';
  service: string;
  product: string;
  version: string;
  isSsl: boolean;
}

export interface VulnerabilitySummary {
  id: string;
  type: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  category: string;
  cvssScore?: number;
  cweId?: string;
  attackPattern?: string; // MITRE ATT&CK ID
  verified: boolean;
}

/** Edge connecting two nodes in the attack graph */
export interface AttackEdge {
  id: string;
  sourceId: string;
  targetId: string;
  edgeType: AttackEdgeType;
  label: string;
  description: string;
  
  // Vulnerability that enables this edge
  vulnerabilityId?: string;
  
  // Probability of successful exploitation (0-1)
  exploitability: number;
  
  // Impact if successfully exploited (0-10)
  impact: number;
  
  // Combined risk score
  riskScore: number;
}

export type AttackEdgeType = 
  | 'network_access'
  | 'service_exploit'
  | 'credential_theft'
  | 'lateral_movement'
  | 'privilege_escalation'
  | 'data_exfiltration'
  | 'persistence'
  | 'defense_evasion'
  | 'initial_access';

/** Complete attack path from entry point to objective */
export interface AttackPath {
  id: string;
  name: string;
  description: string;
  
  // Ordered list of edges forming this path
  edges: AttackEdge[];
  
  // Total risk score for this path
  totalRiskScore: number;
  
  // Estimated time to execute (in minutes, rough estimate)
  estimatedTimeMinutes: number;
  
  // Skill level required
  skillLevel: 'low' | 'medium' | 'high' | 'expert';
  
  // MITRE tactics used
  mitreTactics: string[];
  
  // Prerequisites for this attack
  prerequisites: string[];
  
  // Recommended mitigations
  mitigations: string[];
}

/** Complete attack graph */
export interface AttackGraph {
  nodes: AssetNode[];
  edges: AttackEdge[];
  paths: AttackPath[];
  
  // Summary statistics
  summary: {
    totalNodes: number;
    totalEdges: number;
    totalPaths: number;
    criticalPaths: number;
    averagePathLength: number;
    highestRiskScore: number;
    
    // Breakdown by severity
    criticalVulns: number;
    highVulns: number;
    mediumVulns: number;
    lowVulns: number;
    
    // Entry points identified
    entryPoints: string[];
    
    // High-value targets
    highValueTargets: string[];
  };
}

/** Input data for building the attack graph */
export interface ScanDataForMapping {
  assets: Array<{
    id: string;
    ipAddress?: string;
    hostname?: string;
    assetType: string;
    services: Array<{
      port: number;
      protocol: string;
      service: string;
      product: string;
      version: string;
      banner?: string;
    }>;
    vulnerabilities: Array<{
      id: string;
      type: string;
      severity: string;
      title: string;
      category: string;
      cvssScore?: number;
      cweId?: string;
      location?: string;
      payloadUsed?: string;
      verified: boolean;
    }>;
  }>;
}

// ============================================================================
// ATTACK PATTERN RULES DATABASE
// ============================================================================

/**
 * Rules for identifying attack patterns and chains
 * Maps service/vulnerability combinations to possible next steps
 */
const ATTACK_PATTERNS = [
  // ===== INITIAL ACCESS PATTERNS =====
  {
    sourceService: { service: 'http', product: '*' },
    vulnTypes: ['xss_reflected', 'xss_stored'],
    possibleNextSteps: [
      { edgeType: 'initial_access' as const, targetService: '*', description: 'Phishing via XSS to gain credentials' },
      { edgeType: 'credential_theft' as const, targetService: '*', description: 'Session hijacking via stolen cookies' },
    ],
    mitreTactic: 'Initial Access (TA0001)',
    mitreTechnique: 'T1566.001 (Spearphishing Attachment)',
  },
  {
    sourceService: { service: 'http', product: '*' },
    vulnTypes: ['sqli_error', 'sqli_boolean', 'sqli_time'],
    possibleNextSteps: [
      { edgeType: 'initial_access' as const, targetService: '*', description: 'SQL Injection leads to authentication bypass' },
      { edgeType: 'credential_theft' as const, targetService: '*', description: 'Extract credentials from database' },
      { edgeType: 'data_exfiltration' as const, targetService: '*', description: 'Dump sensitive data from database' },
    ],
    mitreTactic: 'Initial Access (TA0001)',
    mitreTechnique: 'T1190 (Exploit Public-Facing Application)',
  },
  {
    sourceService: { service: 'http', product: '*' },
    vulnTypes: ['ssrf', 'path_traversal', 'lfi'],
    possibleNextSteps: [
      { edgeType: 'initial_access' as const, targetService: '*', description: 'Access internal services via SSRF/LFI' },
      { edgeType: 'lateral_movement' as const, targetService: '*', description: 'Pivot to internal network' },
      { edgeType: 'credential_theft' as const, targetService: '*', description: 'Read local config files with credentials' },
    ],
    mitreTactic: 'Initial Access (TA0001)',
    mitreTechnique: 'T1190 (Exploit Public-Facing Application)',
  },

  // ===== SERVICE EXPLOITATION PATTERNS =====
  {
    sourceService: { service: 'ssh', product: '*' },
    vulnTypes: ['default_credentials', 'weak_password', 'command_injection'],
    possibleNextSteps: [
      { edgeType: 'service_exploit' as const, targetService: '*', description: 'Gain shell access via SSH' },
      { edgeType: 'lateral_movement' as const, targetService: '*', description: 'Use SSH access to pivot' },
    ],
    mitreTactic: 'Execution (TA0002)',
    mitreTechnique: 'T1021.004 (Remote Services: SSH)',
  },
  {
    sourceService: { service: 'ftp', product: '*' },
    vulnTypes: ['default_credentials', 'anonymous_access', 'command_injection'],
    possibleNextSteps: [
      { edgeType: 'service_exploit' as const, targetService: '*', description: 'Access files via FTP' },
      { edgeType: 'credential_theft' as const, targetService: '*', description: 'Download config files with credentials' },
    ],
    mitreTactic: 'Collection (TA0009)',
    mitreTechnique: 'T1005 (Data from Local System)',
  },
  {
    sourceService: { service: 'rdp', product: '*' },
    vulnTypes: ['default_credentials', 'bluekeep', 'weak_auth'],
    possibleNextSteps: [
      { edgeType: 'service_exploit' as const, targetService: '*', description: 'Gain GUI access via RDP' },
      { edgeType: 'privilege_escalation' as const, targetService: '*', description: 'Escalate privileges on Windows host' },
    ],
    mitreTactic: 'Lateral Movement (TA0008)',
    mitreTechnique: 'T1021.001 (Remote Services: RDP)',
  },
  {
    sourceService: { service: 'mysql', product: '*' },
    vulnTypes: ['default_credentials', 'sqli_error', 'unauthenticated'],
    possibleNextSteps: [
      { edgeType: 'service_exploit' as const, targetService: '*', description: 'Access MySQL database' },
      { edgeType: 'credential_theft' as const, targetService: '*', description: 'Extract hashed passwords from users table' },
      { edgeType: 'data_exfiltration' as const, targetService: '*', description: 'Dump sensitive database contents' },
    ],
    mitreTactic: 'Collection (TA0009)',
    mitreTechnique: 'T1005 (Data from Local System)',
  },
  {
    sourceService: { service: 'redis', product: '*' },
    vulnTypes: ['default_credentials', 'unauthenticated', 'command_injection'],
    possibleNextSteps: [
      { edgeType: 'service_exploit' as const, targetService: '*', description: 'Access Redis instance' },
      { edgeType: 'privilege_escalation' as const, targetService: '*', description: 'Write SSH keys via Redis' },
      { edgeType: 'persistence' as const, targetService: '*', description: 'Establish persistence via cron/webshell' },
    ],
    mitreTactic: 'Execution (TA0002)',
    mitreTechnique: 'T1059.003 (Command and Scripting Interpreter: Windows Command Shell)',
  },
  {
    sourceService: { service: 'mongodb', product: '*' },
    vulnTypes: ['default_credentials', 'unauthenticated'],
    possibleNextSteps: [
      { edgeType: 'service_exploit' as const, targetService: '*', description: 'Access MongoDB database' },
      { edgeType: 'data_exfiltration' as const, targetService: '*', description: 'Extract documents from collections' },
    ],
    mitreTactic: 'Collection (TA0009)',
    mitreTechnique: 'T1005 (Data from Local System)',
  },
  {
    sourceService: { service: 'vnc', product: '*' },
    vulnTypes: ['no_authentication', 'weak_password'],
    possibleNextSteps: [
      { edgeType: 'service_exploit' as const, targetService: '*', description: 'Gain desktop access via VNC' },
    ],
    mitreTactic: 'Lateral Movement (TA0008)',
    mitreTechnique: 'T1021.005 (Remote Services: VNC)',
  },

  // ===== LATERAL MOVEMENT PATTERNS =====
  {
    sourceService: { service: 'smb', product: '*' },
    vulnTypes: ['eternalblue', 'default_credentials', 'smb_leak'],
    possibleNextSteps: [
      { edgeType: 'lateral_movement' as const, targetService: '*', description: 'Move laterally via SMB exploitation' },
      { edgeType: 'privilege_escalation' as const, targetService: '*', description: 'Execute code with SYSTEM privileges' },
    ],
    mitreTactic: 'Lateral Movement (TA0008)',
    mitreTechnique: 'T1021.002 (Remote Services: SMB/Windows Admin Shares)',
  },
  {
    sourceService: { service: 'winrm', product: '*' },
    vulnTypes: ['default_credentials', 'weak_auth'],
    possibleNextSteps: [
      { edgeType: 'lateral_movement' as const, targetService: '*', description: 'Execute commands remotely via WinRM' },
    ],
    mitreTactic: 'Lateral Movement (TA0008)',
    mitreTechnique: 'T1021.006 (Remote Services: WinRM)',
  },

  // ===== PRIVILEGE ESCALATION PATTERNS =====
  {
    sourceService: { service: '*', product: '*' },
    vulnTypes: ['kernel_exploit', 'misconfiguration', 'cron_job', 'suid_binary'],
    possibleNextSteps: [
      { edgeType: 'privilege_escalation' as const, targetService: '*', description: 'Escalate to root/admin privileges' },
      { edgeType: 'defense_evasion' as const, targetService: '*', description: 'Disable security controls with elevated access' },
    ],
    mitreTactic: 'Privilege Escalation (TA0004)',
    mitreTechnique: 'T1068 (Exploitation for Privilege Escalation)',
  },
];

// ============================================================================
// SEVERITY WEIGHTS AND SCORING
// ============================================================================

const SEVERITY_WEIGHTS = {
  critical: 10,
  high: 7,
  medium: 4,
  low: 1,
  info: 0,
};

const EDGE_TYPE_WEIGHTS: Record<AttackEdgeType, number> = {
  initial_access: 3,
  service_exploit: 4,
  credential_theft: 4,
  lateral_movement: 5,
  privilege_escalation: 5,
  data_exfiltration: 6,
  persistence: 4,
  defense_evasion: 3,
};

const SKILL_LEVEL_COMPLEXITY: Record<string, number> = {
  low: 1,
  medium: 2,
  high: 3,
  expert: 4,
};

// ============================================================================
// MAIN ATTACK PATH MAPPER CLASS
// ============================================================================

export class NativeAttackMapper extends EventEmitter {
  private graph: AttackGraph | null = null;

  /**
   * Build complete attack graph from scan data
   */
  public buildGraph(scanData: ScanDataForMapping): AttackGraph {
    this.emit('build-start', { assetCount: scanData.assets.length });

    // Step 1: Build asset nodes
    const nodes = this.buildNodes(scanData.assets);
    this.emit('nodes-built', { count: nodes.length });

    // Step 2: Build attack edges
    const edges = this.buildEdges(nodes);
    this.emit('edges-built', { count: edges.length });

    // Step 3: Identify attack paths
    const paths = this.findAttackPaths(nodes, edges);
    this.emit('paths-found', { count: paths.length });

    // Step 4: Calculate positions for visualization
    this.calculatePositions(nodes);

    // Step 5: Compile summary
    const summary = this.calculateSummary(nodes, edges, paths);

    this.graph = { nodes, edges, paths, summary };
    this.emit('graph-complete', this.graph);

    return this.graph;
  }

  /**
   * Build asset nodes from scan data
   */
  private buildNodes(assets: ScanDataForMapping['assets']): AssetNode[] {
    return assets.map(asset => {
      const services: ServiceInfo[] = asset.services.map(s => ({
        port: s.port,
        protocol: s.protocol as 'tcp' | 'udp',
        service: s.service || 'unknown',
        product: s.product || 'unknown',
        version: s.version || 'unknown',
        isSsl: [443, 8443, 9443, 465, 993, 995].includes(s.port),
      }));

      const vulnerabilities: VulnerabilitySummary[] = asset.vulnerabilities.map(v => ({
        id: v.id,
        type: v.type,
        severity: v.severity as VulnerabilitySummary['severity'],
        title: v.title,
        category: v.category,
        cvssScore: v.cvssScore,
        cweId: v.cweId,
        attackPattern: this.getMitreTechnique(v.cweId, v.type),
        verified: v.verified,
      }));

      // Calculate node risk score
      const riskScore = this.calculateNodeRiskScore(vulnerabilities, services);

      return {
        id: asset.id,
        ipAddress: asset.ipAddress,
        hostname: asset.hostname,
        assetType: asset.assetType as AssetNode['assetType'],
        services,
        vulnerabilities,
        riskScore,
      };
    });
  }

  /**
   * Build attack edges between nodes
   */
  private buildEdges(nodes: AssetNode[]): AttackEdge[] {
    const edges: AttackEdge[] = [];
    let edgeCounter = 0;

    for (const sourceNode of nodes) {
      // Find vulnerabilities that could lead to other nodes
      for (const vuln of sourceNode.vulnerabilities) {
        // Look up attack patterns for this vulnerability type
        const patterns = ATTACK_PATTERNS.filter(p => 
          p.vulnTypes.includes(vuln.type) ||
          (p.sourceService.service === '*' || 
           sourceNode.services.some(s => s.service === p.sourceService.service))
        );

        for (const pattern of patterns) {
          for (const step of pattern.possibleNextSteps) {
            // Determine potential targets
            const potentialTargets = this.findPotentialTargets(sourceNode, nodes, step.edgeType);

            for (const targetNode of potentialTargets) {
              if (targetNode.id === sourceNode.id) continue;

              const exploitability = this.calculateExploitability(vuln, sourceNode, targetNode);
              const impact = this.calculateImpact(step.edgeType, targetNode);

              edges.push({
                id: `edge-${++edgeCounter}`,
                sourceId: sourceNode.id,
                targetId: targetNode.id,
                edgeType: step.edgeType,
                label: step.description.substring(0, 50),
                description: step.description,
                vulnerabilityId: vuln.id,
                exploitability,
                impact,
                riskScore: Math.round(exploitability * impact * 10) / 10,
              });
            }
          }
        }
      }

      // Add network connectivity edges (services that allow connection)
      for (const service of sourceNode.services) {
        // If a node has many open ports, it might be a gateway/router
        if (sourceNode.services.length > 10) {
          for (const targetNode of nodes) {
            if (targetNode.id !== sourceNode.id && targetNode.ipAddress) {
              // Check if target is in same subnet (simplified)
              if (this.isSameSubnet(sourceNode.ipAddress, targetNode.ipAddress)) {
                edges.push({
                  id: `edge-${++edgeCounter}`,
                  sourceId: sourceNode.id,
                  targetId: targetNode.id,
                  edgeType: 'network_access',
                  label: 'Network reachable',
                  description: `Direct network connectivity between hosts`,
                  exploitability: 0.7,
                  impact: 2,
                  riskScore: 1.4,
                });
              }
            }
          }
        }
      }
    }

    return edges;
  }

  /**
   * Find potential target nodes for an attack step
   */
  private findPotentialTargets(
    sourceNode: AssetNode,
    allNodes: AssetNode[],
    edgeType: AttackEdgeType
  ): AssetNode[] {
    switch (edgeType) {
      case 'lateral_movement':
        // Lateral movement targets are typically other internal hosts
        return allNodes.filter(n => 
          n.id !== sourceNode.id && 
          n.assetType === 'host' &&
          n.ipAddress
        );

      case 'privilege_escalation':
        // Privilege escalation stays on same node
        return [sourceNode];

      case 'data_exfiltration':
        // Data exfiltration can go anywhere, prefer nodes with databases
        return allNodes.filter(n => 
          n.id !== sourceNode.id &&
          n.services.some(s => ['mysql', 'postgresql', 'mongodb', 'redis'].includes(s.service))
        );

      case 'credential_theft':
        // Credential theft often targets auth services
        return allNodes.filter(n =>
          n.services.some(s => ['ssh', 'rdp', 'winrm', 'ldap', 'ftp'].includes(s.service)) ||
          n.vulnerabilities.some(v => ['xss_stored', 'sqli_error'].includes(v.type))
        );

      default:
        // For other types, return all other nodes
        return allNodes.filter(n => n.id !== sourceNode.id);
    }
  }

  /**
   * Calculate exploitability probability
   */
  private calculateExploitability(
    vuln: VulnerabilitySummary,
    source: AssetNode,
    target: AssetNode
  ): number {
    let baseExploitability = 0.5;

    // Adjust by verification status
    if (vuln.verified) baseExploitability += 0.3;

    // Adjust by severity
    const severityFactor = SEVERITY_WEIGHTS[vuln.severity] / 10;
    baseExploitability *= (0.5 + severityFactor);

    // Adjust by CVSS score if available
    if (vuln.cvssScore) {
      baseExploitability = vuln.cvssScore / 10;
    }

    // Known exploits increase exploitability
    if (vuln.type.includes('default') || vuln.type.includes('weak')) {
      baseExploitability += 0.2;
    }

    // Target hardening (more services = potentially more hardened? or more attack surface?)
    if (target.services.length > 20) {
      baseExploitability -= 0.1; // Might be well-monitored
    }

    return Math.min(1, Math.max(0.1, baseExploitability));
  }

  /**
   * Calculate impact of successful exploitation
   */
  private calculateImpact(edgeType: AttackEdgeType, target: AssetNode): number {
    let baseImpact = EDGE_TYPE_WEIGHTS[edgeType];

    // Increase impact if target has sensitive services
    const sensitiveServices = ['mysql', 'postgresql', 'mongodb', 'redis', 'ldap', 'active directory'];
    if (target.services.some(s => sensitiveServices.includes(s.service))) {
      baseImpact += 2;
    }

    // Increase impact if target has critical vulns
    if (target.vulnerabilities.some(v => v.severity === 'critical')) {
      baseImpact += 1;
    }

    // Domain controller / AD has very high impact
    if (target.services.some(s => s.service === 'ldap' || s.product.toLowerCase().includes('active'))) {
      baseImpact += 3;
    }

    return Math.min(10, baseImpact);
  }

  /**
   * Find attack paths through the graph using DFS
   */
  private findAttackPaths(nodes: AssetNode[], edges: AttackEdge[]): AttackPath[] {
    const paths: AttackPath[] = [];
    let pathCounter = 0;

    // Find entry points (nodes with external-facing vulns)
    const entryPoints = nodes.filter(n =>
      n.vulnerabilities.some(v =>
        ['xss_reflected', 'xss_stored', 'sqli_error', 'sqli_boolean', 'sqli_time', 
         'ssrf', 'path_traversal', 'lfi', 'open_redirect', 'command_injection'].includes(v.type)
      ) ||
      n.services.some(s => [80, 443, 8080, 8443, 3000, 5000].includes(s.port))
    );

    // Find high-value targets
    const highValueTargets = nodes.filter(n =>
      n.services.some(s => 
        ['mysql', 'postgresql', 'mongodb', 'redis', 'ldap', 'rdp', 'vnc', 'smb'].includes(s.service)
      ) ||
      n.riskScore > 7
    );

    // Generate paths from each entry point to each high-value target
    for (const entryPoint of entryPoints) {
      for (const target of highValueTargets) {
        if (entryPoint.id === target.id) continue;

        const foundPaths = this.dfsFindPaths(
          entryPoint,
          target,
          nodes,
          edges,
          [],
          new Set()
        );

        for (const pathEdges of foundPaths) {
          if (pathEdges.length === 0) continue;

          const totalRiskScore = pathEdges.reduce((sum, e) => sum + e.riskScore, 0) / pathEdges.length;
          const maxSkillLevel = this.calculateRequiredSkillLevel(pathEdges);
          
          paths.push({
            id: `path-${++pathCounter}`,
            name: `${entryPoint.hostname || entryPoint.ipAddress} → ${target.hostname || target.ipAddress}`,
            description: `Attack chain from ${entryPoint.hostname || entryPoint.ipAddress} to ${target.hostname || target.ipAddress}`,
            edges: pathEdges,
            totalRiskScore: Math.round(totalRiskScore * 10) / 10,
            estimatedTimeMinutes: pathEdges.length * 30, // Rough estimate: 30 min per step
            skillLevel: maxSkillLevel,
            mitreTactics: [...new Set(pathEdges.flatMap(e => 
              this.getEdgeMitreTactic(e.edgeType)
            ))],
            prerequisites: this.generatePrerequisites(pathEdges),
            mitigations: this.generateMitigations(pathEdges),
          });
        }
      }
    }

    // Sort by risk score descending
    return paths.sort((a, b) => b.totalRiskScore - a.totalRiskScore);
  }

  /**
   * Depth-first search to find paths between nodes
   */
  private dfsFindPaths(
    current: AssetNode,
    target: AssetNode,
    nodes: AssetNode[],
    edges: AttackEdge[],
    currentPath: AttackEdge[],
    visited: Set<string>
  ): AttackEdge[][] {
    const results: AttackEdge[][] = [];

    if (current.id === target.id && currentPath.length > 0) {
      return [currentPath];
    }

    // Limit path length to prevent infinite loops
    if (currentPath.length >= 5) return results;

    visited.add(current.id);

    // Find outgoing edges from current node
    const outgoingEdges = edges.filter(e => e.sourceId === current.id);

    for (const edge of outgoingEdges) {
      if (visited.has(edge.targetId)) continue;

      const targetNode = nodes.find(n => n.id === edge.targetId);
      if (!targetNode) continue;

      const newPath = [...currentPath, edge];
      const subPaths = this.dfsFindPaths(targetNode, target, nodes, edges, newPath, new Set(visited));
      
      results.push(...subPaths);
    }

    return results;
  }

  /**
   * Calculate positions for graph visualization (force-directed-like layout)
   */
  private calculatePositions(nodes: AssetNode[]): void {
    const centerX = 500;
    const centerY = 400;
    const radiusX = 450;
    const radiusY = 350;

    nodes.forEach((node, index) => {
      const angle = (2 * Math.PI * index) / nodes.length;
      node.position = {
        x: centerX + radiusX * Math.cos(angle),
        y: centerY + radiusY * Math.sin(angle),
      };
    });
  }

  /**
   * Calculate comprehensive summary statistics
   */
  private calculateSummary(
    nodes: AssetNode[],
    edges: AttackEdge[],
    paths: AttackPath[]
  ): AttackGraph['summary'] {
    const allVulns = nodes.flatMap(n => n.vulnerabilities);
    
    return {
      totalNodes: nodes.length,
      totalEdges: edges.length,
      totalPaths: paths.length,
      criticalPaths: paths.filter(p => p.totalRiskScore >= 7).length,
      averagePathLength: paths.length > 0 
        ? paths.reduce((sum, p) => sum + p.edges.length, 0) / paths.length 
        : 0,
      highestRiskScore: paths.length > 0 
        ? Math.max(...paths.map(p => p.totalRiskScore)) 
        : 0,

      criticalVulns: allVulns.filter(v => v.severity === 'critical').length,
      highVulns: allVulns.filter(v => v.severity === 'high').length,
      mediumVulns: allVulns.filter(v => v.severity === 'medium').length,
      lowVulns: allVulns.filter(v => v.severity === 'low').length,

      entryPoints: nodes
        .filter(n => n.vulnerabilities.some(v => 
          ['xss_reflected', 'xss_stored', 'sqli_error', 'ssrf', 'path_traversal'].includes(v.type)
        ))
        .map(n => n.hostname || n.ipAddress || n.id),

      highValueTargets: nodes
        .filter(n => n.riskScore > 6 || n.services.some(s => 
          ['mysql', 'postgresql', 'redis', 'ldap', 'rdp'].includes(s.service)
        ))
        .map(n => n.hostname || n.ipAddress || n.id),
    };
  }

  // ==========================================================================
  // HELPER METHODS
  // ==========================================================================

  private calculateNodeRiskScore(vulns: VulnerabilitySummary[], services: ServiceInfo[]): number {
    if (vulns.length === 0) return 0;

    const vulnScore = vulns.reduce((sum, v) => sum + SEVERITY_WEIGHTS[v.severity], 0);
    const serviceRisk = services.length * 0.5;
    const sensitiveServices = services.filter(s => 
      [22, 3389, 3306, 5432, 27017, 6379, 389].includes(s.port)
    ).length * 2;

    const rawScore = (vulnScore + serviceRisk + sensitiveServices) / vulns.length;
    return Math.min(10, Math.round(rawScore * 10) / 10);
  }

  private getMitreTechnique(cweId?: string, vulnType?: string): string | undefined {
    const mapping: Record<string, string> = {
      'CWE-89': 'T1190',
      'CWE-79': 'T1059.007',
      'CWE-918': 'T1190',
      'CWE-22': 'T1005',
      'CWE-98': 'T1005',
      'CWE-78': 'T1059.004',
      'CWE-306': 'T1110',
      'CWE-862': 'T1221',
      'CWE-200': 'T1083',
      'CWE-16': 'T1565',
      'CWE-1021': 'T1188',
      'CWE-434': 'T1190',
      sqli_error: 'T1190',
      sqli_time: 'T1190',
      xss_reflected: 'T1059.007',
      xss_stored: 'T1057',
      ssrf: 'T1190',
      path_traversal: 'T1005',
      lfi: 'T1005',
      command_injection: 'T1059.004',
      default_credentials: 'T1078',
      open_redirect: 'T1204.001',
    };

    if (cweId && mapping[cweId]) return mapping[cweId];
    if (vulnType && mapping[vulnType]) return mapping[vulnType];
    return undefined;
  }

  private getEdgeMitreTactic(edgeType: AttackEdgeType): string[] {
    const tacticMap: Record<AttackEdgeType, string[]> = {
      initial_access: ['Initial Access (TA0001)'],
      service_exploit: ['Execution (TA0002)', 'Persistence (TA0003)'],
      credential_theft: ['Credential Access (TA0006)', 'Collection (TA0009)'],
      lateral_movement: ['Lateral Movement (TA0008)'],
      privilege_escalation: ['Privilege Escalation (TA0004)'],
      data_exfiltration: ['Exfiltration (TA0010)'],
      persistence: ['Persistence (TA0003)'],
      defense_evasion: ['Defense Evasion (TA0005)'],
    };

    return tacticMap[edgeType] || ['Unknown'];
  }

  private calculateRequiredSkillLevel(edges: AttackEdge[]): 'low' | 'medium' | 'high' | 'expert' {
    let maxComplexity = 0;

    for (const edge of edges) {
      if (edge.exploitability < 0.4) maxComplexity = Math.max(maxComplexity, 3);
      else if (edge.exploitability < 0.7) maxComplexity = Math.max(maxComplexity, 2);
      else maxComplexity = Math.max(maxComplexity, 1);
    }

    if (maxComplexity >= 3) return 'expert';
    if (maxComplexity >= 2) return 'high';
    if (maxComplexity >= 1.5) return 'medium';
    return 'low';
  }

  private generatePrerequisites(edges: AttackEdge[]): string[] {
    const prereqs: string[] = [];

    for (const edge of edges) {
      if (edge.edgeType === 'credential_theft') {
        prereqs.push('Valid user credentials or session token');
      }
      if (edge.edgeType === 'lateral_movement') {
        prereqs.push('Access to internal network');
      }
      if (edge.edgeType === 'privilege_escalation') {
        prereqs.push('Shell access on target system');
      }
    }

    return [...new Set(prereqs)];
  }

  private generateMitigations(edges: AttackEdge[]): string[] {
    const mitigations = new Set<string>();

    for (const edge of edges) {
      switch (edge.edgeType) {
        case 'initial_access':
          mitigations.add('Implement WAF rules');
          mitigations.add('Keep software patched');
          mitigations.add('Input validation');
          break;
        case 'service_exploit':
          mitigations.add('Disable unused services');
          mitigations.add('Change default credentials');
          mitigations.add('Network segmentation');
          break;
        case 'credential_theft':
          mitigations.add('Enable MFA everywhere');
          mitigations.add('Use password manager');
          mitigations.add('Implement credential rotation');
          break;
        case 'lateral_movement':
          mitigations.add('Network segmentation');
          mitigations.add('Zero-trust architecture');
          mitigations.add('Monitor lateral connections');
          break;
        case 'privilege_escalation':
          mitigations.add('Principle of least privilege');
          mitigations.add('Patch kernel promptly');
          mitigations.add('Audit SUID binaries');
          break;
        case 'data_exfiltration':
          mitigations.add('DLP solution');
          mitigations.add('Encrypt sensitive data');
          mitigations.add('Monitor data flows');
          break;
        case 'persistence':
          mitigations.add('File integrity monitoring');
          mitigations.add('EDR solution');
          mitigations.add('Audit startup items');
          break;
      }
    }

    return Array.from(mitigations);
  }

  private isSameSubnet(ip1?: string, ip2?: string): boolean {
    if (!ip1 || !ip2) return false;
    
    const parts1 = ip1.split('.').slice(0, 3).join('.');
    const parts2 = ip2.split('.').slice(0, 3).join('.');
    
    return parts1 === parts2;
  }

  /**
   * Get the built graph
   */
  public getGraph(): AttackGraph | null {
    return this.graph;
  }

  /**
   * Export graph as JSON-serializable object
   */
  public exportGraph(): object | null {
    if (!this.graph) return null;
    
    return JSON.parse(JSON.stringify(this.graph, (key, value) => {
      // Convert Map/Set to arrays if needed
      return value;
    }));
  }

  /**
   * Get critical attack paths (risk score >= 7)
   */
  public getCriticalPaths(): AttackPath[] {
    if (!this.graph) return [];
    return this.graph.paths.filter(p => p.totalRiskScore >= 7);
  }

  /**
   * Get recommended immediate actions based on graph analysis
   */
  public getRecommendations(): Array<{
    priority: 'immediate' | 'short-term' | 'long-term';
    action: string;
    rationale: string;
    affectedAssets: string[];
  }> {
    if (!this.graph) return [];

    const recommendations: ReturnType<typeof this.getRecommendations> = [];

    // Critical vulnerabilities should be addressed immediately
    const criticalVulns = this.graph.nodes
      .flatMap(n => n.vulnerabilities.filter(v => v.severity === 'critical').map(v => ({ ...v, nodeId: n.id })));

    if (criticalVulns.length > 0) {
      recommendations.push({
        priority: 'immediate',
        action: `Patch ${criticalVulns.length} critical vulnerabilities`,
        rationale: 'Critical vulnerabilities provide easy initial access for attackers',
        affectedAssets: [...new Set(criticalVulns.map(v => v.nodeId))],
      });
    }

    // Default credentials
    const defaultCredIssues = this.graph.edges.filter(e => 
      e.label.toLowerCase().includes('default')
    );
    if (defaultCredIssues.length > 0) {
      recommendations.push({
        priority: 'immediate',
        action: 'Change all default credentials',
        rationale: `${defaultCredIssues.length} services may use default credentials`,
        affectedAssets: [...new Set(defaultCredIssues.map(e => e.targetId))],
      });
    }

    // Network segmentation
    const lateralMovementEdges = this.graph.edges.filter(e => e.edgeType === 'lateral_movement');
    if (lateralMovementEdges.length > 3) {
      recommendations.push({
        priority: 'short-term',
        action: 'Implement network segmentation',
        rationale: `High lateral movement risk (${lateralMovementEdges.length} paths identified)`,
        affectedAssets: [...new Set(lateralMovementEdges.flatMap(e => [e.sourceId, e.targetId]))],
      });
    }

    // Missing security headers
    const headerIssues = this.graph.nodes
      .filter(n => n.vulnerabilities.some(v => v.type === 'missing_header'))
      .map(n => n.id);
    if (headerIssues.length > 0) {
      recommendations.push({
        priority: 'short-term',
        action: 'Add security headers to web applications',
        rationale: `${headerIssues.length} assets missing critical security headers`,
        affectedAssets: headerIssues,
      });
    }

    // Long-term recommendations
    recommendations.push({
      priority: 'long-term',
      action: 'Implement continuous security monitoring',
      rationale: 'Automated scanning and alerting reduces detection time',
      affectedAssets: this.graph.nodes.map(n => n.id),
    });

    recommendations.push({
      priority: 'long-term',
      action: 'Conduct regular penetration testing',
      rationale: 'Human expertise catches what automated tools miss',
      affectedAssets: this.graph.nodes.map(n => n.id),
    });

    return recommendations;
  }
}

// ============================================================================
// EXPORTS
// ============================================================================

export default NativeAttackMapper;

// ============================================================================
// HTTP SERVER - Microservice Endpoint
// ============================================================================

const SERVER_PORT = parseInt(process.env.PORT || '3012', 10);

const server = Bun.serve({
  port: SERVER_PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    
    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    };
    
    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }
    
    // Health check
    if (url.pathname === '/health' && req.method === 'GET') {
      return Response.json({
        status: 'ok',
        service: 'attack-mapper',
        version: '1.0.0',
        timestamp: new Date().toISOString(),
        endpoints: ['/health', '/api/execute'],
      }, { headers: corsHeaders });
    }
    
    // Execute endpoint
    if (url.pathname === '/api/execute' && req.method === 'POST') {
      try {
        const body = await req.json();
        const { scanData } = body;
        
        if (!scanData) {
          return Response.json({ 
            success: false, 
            error: 'Missing required parameter: scanData' 
          }, { status: 400, headers: corsHeaders });
        }
        
        // Validate scanData structure
        if (!scanData.assets || !Array.isArray(scanData.assets)) {
          return Response.json({ 
            success: false, 
            error: 'scanData must contain an assets array' 
          }, { status: 400, headers: corsHeaders });
        }
        
        const mapper = new NativeAttackMapper();
        
        // Set a timeout for mapping (5 minutes max)
        const mapPromise = Promise.resolve(mapper.buildGraph(scanData));
        const timeoutPromise = new Promise((_, reject) => 
          setTimeout(() => reject(new Error('Mapping timeout exceeded (5 minutes)')), 300000)
        );
        
        const result = await Promise.race([mapPromise, timeoutPromise]);
        
        return Response.json({
          success: true,
          data: result,
        }, { headers: corsHeaders });
      } catch (error) {
        return Response.json({ 
          success: false, 
          error: error instanceof Error ? error.message : String(error) 
        }, { status: 500, headers: corsHeaders });
      }
    }
    
    return Response.json({ error: 'Not Found' }, { status: 404, headers: corsHeaders });
  },
});

console.log(`[attack-mapper] Service running on port ${SERVER_PORT}`);
export { server };
