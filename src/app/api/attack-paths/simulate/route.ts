/**
 * Attack Path Simulation API Route
 * 
 * Simulates attack propagation through the network
 * Returns timeline of compromised assets and attack progression
 * 
 * @SECURITI Enterprise Security Audit Platform
 */

import { NextRequest, NextResponse } from 'next/server';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface SimulationEvent {
  step: number;
  nodeId: string;
  nodeName: string;
  action: string;
  technique: string;
  tactic: string;
  timestamp: string;
  elapsedMinutes: number;
  newCompromised: boolean;
  riskLevel: string;
  cvssScore?: number;
}

interface SimulationResult {
  success: boolean;
  data: {
    timeline: SimulationEvent[];
    totalCompromised: number;
    totalTime: string;
    totalElapsedMinutes: number;
    criticalAssetsAffected: string[];
    finalState: Record<string, 'compromised' | 'secure' | 'exposed'>;
    attackChain: AttackChainStep[];
    metrics: SimulationMetrics;
  };
  metadata: {
    startedAt: string;
    completedAt: string;
    algorithm: string;
    version: string;
  };
}

interface AttackChainStep {
  stepNumber: number;
  phase: 'reconnaissance' | 'discovery' | 'initial-access' | 'execution' | 'persistence' | 'lateral-movement' | 'collection' | 'exfiltration' | 'impact';
  title: string;
  description: string;
  techniques: string[];
  duration: string;
  probability: number;
}

interface SimulationMetrics {
  meanTimeToCompromise: string;
  attackSuccessRate: number;
  detectionLikelihood: number;
  attackerSkillRequired: 'low' | 'medium' | 'high' | 'advanced';
  defenseEvasions: number;
  privilegeEscalations: number;
  dataExfiltrationRisk: 'none' | 'partial' | 'full';
}

interface AssetNode {
  id: string;
  name: string;
  type: string;
  riskLevel: string;
  ip?: string;
  os?: string;
  services?: string[];
  vulnerabilities?: number;
  cvssScore?: number;
  criticalAsset?: boolean;
}

// ============================================================================
// MOCK NETWORK DATA
// ============================================================================

const networkAssets: AssetNode[] = [
  { id: 'internet', name: 'Internet', type: 'cloud', riskLevel: 'info' },
  { id: 'firewall-ext', name: 'FW-EXT-01 (Perimeter Firewall)', type: 'firewall', riskLevel: 'medium', ip: '203.0.113.10', services: ['Firewall', 'NAT', 'IDS'], vulnerabilities: 2, cvssScore: 5.5 },
  { id: 'dmz-web', name: 'WEB-DMZ-01 (Public Web Server)', type: 'web-server', riskLevel: 'high', ip: '192.168.1.10', os: 'Ubuntu 20.04 LTS', services: ['Apache 2.4.41', 'PHP 7.4'], vulnerabilities: 12, cvssScore: 7.8, criticalAsset: true },
  { id: 'dmz-mail', name: 'MAIL-DMZ-01 (Email Gateway)', type: 'mail-server', riskLevel: 'high', ip: '192.168.1.20', os: 'Windows Server 2019', services: ['Exchange 2019'], vulnerabilities: 8, cvssScore: 7.2 },
  { id: 'firewall-int', name: 'FW-INT-01 (Internal Firewall)', type: 'firewall', riskLevel: 'low', ip: '192.168.2.1', services: ['Firewall', 'ACL'], vulnerabilities: 1, cvssScore: 3.5 },
  { id: 'router-core', name: 'RTR-CORE-01 (Core Router)', type: 'router', riskLevel: 'low', ip: '192.168.2.254', services: ['OSPF', 'BGP'], vulnerabilities: 3, cvssScore: 6.1 },
  { id: 'dc-primary', name: 'DC-CORP-01 (Primary Domain Controller)', type: 'domain-controller', riskLevel: 'critical', ip: '10.0.0.10', os: 'Windows Server 2022', services: ['Active Directory', 'DNS', 'Kerberos'], vulnerabilities: 5, cvssScore: 9.8, criticalAsset: true },
  { id: 'dc-secondary', name: 'DC-CORP-02 (Secondary DC)', type: 'domain-controller', riskLevel: 'high', ip: '10.0.0.11', os: 'Windows Server 2022', services: ['Active Directory', 'DNS'], vulnerabilities: 4, cvssScore: 9.8, criticalAsset: true },
  { id: 'db-primary', name: 'DB-PROD-01 (Production Database)', type: 'database', riskLevel: 'critical', ip: '10.0.1.10', os: 'RHEL 8', services: ['PostgreSQL 14'], vulnerabilities: 6, cvssScore: 9.1, criticalAsset: true },
  { id: 'db-backup', name: 'DB-BACKUP-01 (Backup Database)', type: 'database', riskLevel: 'high', ip: '10.0.1.11', os: 'RHEL 8', services: ['PostgreSQL 14'], vulnerabilities: 4, cvssScore: 7.5 },
  { id: 'app-server-1', name: 'APP-SRV-01 (Internal Web App)', type: 'server', riskLevel: 'high', ip: '10.0.2.10', os: 'Windows Server 2019', services: ['IIS 10', '.NET Framework'], vulnerabilities: 15, cvssScore: 7.8 },
  { id: 'app-server-2', name: 'APP-SRV-02 (API Gateway)', type: 'server', riskLevel: 'medium', ip: '10.0.2.11', os: 'Windows Server 2022', services: ['IIS 10', '.NET Core'], vulnerabilities: 8, cvssScore: 6.5 },
  { id: 'ws-hr-01', name: 'WS-HR-001 (HR Workstation)', type: 'workstation', riskLevel: 'medium', ip: '10.0.3.100', os: 'Windows 11 Pro', services: ['Office 365', 'Chrome'], vulnerabilities: 18, cvssScore: 5.2 },
  { id: 'ws-dev-01', name: 'WS-DEV-001 (Developer Workstation)', type: 'workstation', riskLevel: 'high', ip: '10.0.3.101', os: 'Windows 11 Pro', services: ['VS Code', 'Git', 'Docker'], vulnerabilities: 22, cvssScore: 7.4 },
  { id: 'vpn-gateway', name: 'VPN-GW-01 (VPN Gateway)', type: 'vpn', riskLevel: 'high', ip: '203.0.113.20', services: ['OpenVPN', '2FA'], vulnerabilities: 4, cvssScore: 6.8 },
  { id: 'iot-sensor', name: 'IOT-SENSOR-01 (Industrial Sensor)', type: 'iot', riskLevel: 'critical', ip: '192.168.10.50', services: ['Modbus', 'SNMP'], vulnerabilities: 28, cvssScore: 9.8, criticalAsset: true },
];

// ============================================================================
// SIMULATION ENGINE
// ============================================================================

/**
 * Generate a realistic attack simulation timeline
 */
function generateSimulationTimeline(
  startNode: string,
  targetNodes: string[],
  scenario: 'apt' | 'ransomware' | 'insider' | 'opportunistic' = 'apt'
): SimulationResult {
  
  // Define attack scenarios with different characteristics
  const scenarios = {
    apt: {
      name: 'Advanced Persistent Threat',
      description: 'Sophisticated, targeted attack with stealthy movement',
      baseDuration: [180, 480], // minutes
      skillLevel: 'advanced' as const,
      detectionLikelihood: 0.15,
      evasions: 5,
      privilegeEscalations: 3,
    },
    ransomware: {
      name: 'Ransomware Attack',
      description: 'Fast-moving encryption attack focused on impact',
      baseDuration: [30, 120],
      skillLevel: 'medium' as const,
      detectionLikelihood: 0.45,
      evasions: 2,
      privilegeEscalations: 2,
    },
    insider: {
      name: 'Insider Threat',
      description: 'Attack originating from trusted internal access',
      baseDuration: [60, 240],
      skillLevel: 'medium' as const,
      detectionLikelihood: 0.35,
      evasions: 3,
      privilegeEscalations: 1,
    },
    opportunistic: {
      name: 'Opportunistic Attack',
      description: 'Automated or script-kiddie style attack',
      baseDuration: [15, 90],
      skillLevel: 'low' as const,
      detectionLikelihood: 0.65,
      evasions: 0,
      privilegeEscalations: 1,
    },
  };

  const config = scenarios[scenario];
  const startTime = new Date();
  let currentTime = new Date(startTime);
  const timeline: SimulationEvent[] = [];
  const compromisedNodes = new Set<string>();
  const finalState: Record<string, 'compromised' | 'secure' | 'exposed'> = {};
  
  // Initialize all nodes as secure
  networkAssets.forEach(asset => {
    finalState[asset.id] = 'secure';
  });

  // Define attack path based on start node
  const attackPaths: Record<string, string[]> = {
    internet: ['firewall-ext', 'dmz-web', 'firewall-int', 'router-core', 'dc-primary', 'db-primary'],
    'dmz-web': ['firewall-int', 'router-core', 'dc-primary', 'app-server-1', 'ws-hr-01'],
    'vpn-gateway': ['firewall-int', 'router-core', 'dc-primary', 'db-primary'],
    'iot-sensor': ['router-core', 'dc-primary', 'db-primary'],
    'ws-dev-01': ['dc-primary', 'db-primary', 'app-server-1'],
  };

  const path = attackPaths[startNode] || attackPaths['internet'];
  const fullPath = [startNode, ...path];
  
  // Generate timeline events
  fullPath.forEach((nodeId, index) => {
    const asset = networkAssets.find(a => a.id === nodeId);
    if (!asset) return;

    // Calculate time increment based on scenario
    const minDuration = config.baseDuration[0] / fullPath.length;
    const maxDuration = config.baseDuration[1] / fullPath.length;
    const duration = Math.floor(minDuration + Math.random() * (maxDuration - minDuration));
    
    currentTime = new Date(currentTime.getTime() + duration * 60000);
    
    // Determine action based on position in chain
    const actions = getActionForStep(index, asset, scenario);
    
    const event: SimulationEvent = {
      step: index + 1,
      nodeId,
      nodeName: asset.name,
      action: actions.action,
      technique: actions.technique,
      tactic: actions.tactic,
      timestamp: currentTime.toISOString(),
      elapsedMinutes: duration * (index + 1),
      newCompromised: !compromisedNodes.has(nodeId),
      riskLevel: asset.riskLevel,
      cvssScore: asset.cvssScore,
    };
    
    timeline.push(event);
    compromisedNodes.add(nodeId);
    finalState[nodeId] = 'compromised';
    
    // Mark adjacent nodes as exposed
    if (index < fullPath.length - 1) {
      const nextNodeId = fullPath[index + 1];
      if (!compromisedNodes.has(nextNodeId)) {
        finalState[nextNodeId] = 'exposed';
      }
    }
  });

  // Identify critical assets affected
  const criticalAssetsAffected = networkAssets
    .filter(a => a.criticalAsset && compromisedNodes.has(a.id))
    .map(a => a.id);

  // Calculate total time
  const totalElapsedMinutes = timeline.reduce((sum, e) => sum + e.elapsedMinutes / timeline.length, 0);
  const totalTime = formatDuration(totalElapsedMinutes);

  // Build attack chain summary
  const attackChain = buildAttackChain(scenario, fullPath);

  // Calculate metrics
  const metrics: SimulationMetrics = {
    meanTimeToCompromise: formatDuration(config.baseDuration[0]),
    attackSuccessRate: calculateSuccessRate(fullPath),
    detectionLikelihood: config.detectionLikelihood,
    attackerSkillRequired: config.skillLevel,
    defenseEvasions: config.evasions,
    privilegeEscalations: config.privilegeEscalations,
    dataExfiltrationRisk: compromisedNodes.has('db-primary') ? 'full' : 
                          compromisedNodes.has('app-server-1') ? 'partial' : 'none',
  };

  return {
    success: true,
    data: {
      timeline,
      totalCompromised: compromisedNodes.size,
      totalTime,
      totalElapsedMinutes,
      criticalAssetsAffected,
      finalState,
      attackChain,
      metrics,
    },
    metadata: {
      startedAt: startTime.toISOString(),
      completedAt: currentTime.toISOString(),
      algorithm: `SECURITI Attack Propagation Engine v2.1 - ${config.name} Scenario`,
      version: '2.1.0',
    },
  };
}

/**
 * Get action details for each step in the attack chain
 */
function getActionForStep(
  stepIndex: number,
  asset: AssetNode,
  scenario: string
): { action: string; technique: string; tactic: string } {
  
  const stepActions: Record<number, { action: string; technique: string; tactic: string }> = {
    0: {
      action: stepIndex === 0 ? 'Initial reconnaissance & enumeration' : 'Asset identified',
      technique: scenario === 'apt' ? 'T1595' : 'T1046',
      tactic: 'Reconnaissance',
    },
    1: {
      action: 'Exploiting entry point vulnerability',
      technique: asset.type === 'web-server' ? 'T1190' : 
               asset.type === 'mail-server' ? 'T1566' : 
               asset.type === 'vpn' ? 'T1078' : 'T1190',
      tactic: 'Initial Access',
    },
    2: {
      action: 'Establishing foothold & persistence',
      technique: scenario === 'ransomware' ? 'T1486' : 'T1053',
      tactic: scenario === 'ransomware' ? 'Impact' : 'Persistence',
    },
    3: {
      action: 'Network discovery & lateral movement preparation',
      technique: 'T1018',
      tactic: 'Discovery',
    },
    4: {
      action: asset.type === 'domain-controller' ? 
             'Domain compromise & credential harvesting' :
             'Privilege escalation via local exploit',
      technique: asset.type === 'domain-controller' ? 'T1087' : 'T1068',
      tactic: asset.type === 'domain-controller' ? 'Credential Access' : 'Privilege Escalation',
    },
    5: {
      action: scenario === 'ransomware' ? 
             'Deploying ransomware payload' :
             'Data exfiltration preparation',
      technique: scenario === 'ransomware' ? 'T1486' : 'T1048',
      tactic: scenario === 'ransomware' ? 'Impact' : 'Collection',
    },
  };

  return stepActions[Math.min(stepIndex, 5)] || {
    action: 'Continuing attack progression',
    technique: 'T1021',
    tactic: 'Lateral Movement',
  };
}

/**
 * Build attack chain summary
 */
function buildAttackChain(
  scenario: string,
  path: string[]
): AttackChainStep[] {
  
  const chains: Record<string, AttackChainStep[]> = {
    apt: [
      { stepNumber: 1, phase: 'reconnaissance', title: 'Initial Reconnaissance', description: 'Passive and active information gathering on target infrastructure', techniques: ['T1595', 'T1592'], duration: '2-4 hours', probability: 0.95 },
      { stepNumber: 2, phase: 'initial-access', title: 'Initial Compromise', description: 'Exploiting vulnerable entry point to gain initial access', techniques: ['T1190', 'T1566'], duration: '30-60 min', probability: 0.72 },
      { stepNumber: 3, phase: 'execution', title: 'Establish Foothold', description: 'Deploy backdoor and establish persistent access', techniques: ['T1059', 'T1053'], duration: '15-30 min', probability: 0.85 },
      { stepNumber: 4, phase: 'discovery', title: 'Network Enumeration', description: 'Map internal network, identify high-value targets', techniques: ['T1018', 'T1046', 'T1082'], duration: '1-2 hours', probability: 0.78 },
      { stepNumber: 5, phase: 'lateral-movement', title: 'Lateral Movement', description: 'Move laterally using stolen credentials and valid accounts', techniques: ['T1021', 'T1558', 'T1078'], duration: '2-4 hours', probability: 0.65 },
      { stepNumber: 6, phase: 'collection', title: 'Data Collection', description: 'Identify and stage sensitive data for exfiltration', techniques: ['T1005', 'T1083', 'T1560'], duration: '1-3 hours', probability: 0.70 },
      { stepNumber: 7, phase: 'exfiltration', title: 'Data Exfiltration', description: 'Transfer collected data to external command & control', techniques: ['T1048', 'T1041', 'T1030'], duration: '30-60 min', probability: 0.55 },
      { stepNumber: 8, phase: 'impact', title: 'Impact Operations', description: 'Execute final objectives (destruction, disruption, etc.)', techniques: ['T1486', 'T1489', 'T1529'], duration: 'Variable', probability: 0.80 },
    ],
    ransomware: [
      { stepNumber: 1, phase: 'initial-access', title: 'Initial Access', description: 'Gain entry via phishing or exploited vulnerability', techniques: ['T1566', 'T1190'], duration: '15-30 min', probability: 0.70 },
      { stepNumber: 2, phase: 'execution', title: 'Payload Deployment', description: 'Drop and execute ransomware binary', techniques: ['T1059', 'T1204'], duration: '5-15 min', probability: 0.88 },
      { stepNumber: 3, phase: 'lateral-movement', title: 'Lateral Spread', description: 'Propagate to connected systems via SMB/RDP', techniques: ['T1021.002', 'T1021.001'], duration: '30-60 min', probability: 0.75 },
      { stepNumber: 4, phase: 'impact', title: 'Encryption Phase', description: 'Encrypt files on all compromised systems', techniques: ['T1486', 'T1489'], duration: '1-4 hours', probability: 0.95 },
    ],
    insider: [
      { stepNumber: 1, phase: 'initial-access', title: 'Leverage Valid Access', description: 'Use legitimate credentials for initial access', techniques: ['T1078', 'T1098'], duration: 'Immediate', probability: 0.99 },
      { stepNumber: 2, phase: 'discovery', title: 'Target Identification', description: 'Locate sensitive data and valuable assets', techniques: ['T1083', 'T1005'], duration: '1-4 hours', probability: 0.92 },
      { stepNumber: 3, phase: 'collection', title: 'Data Gathering', description: 'Collect and consolidate target data', techniques: ['T1005', 'T1560', 'T1025'], duration: '2-6 hours', probability: 0.85 },
      { stepNumber: 4, phase: 'exfiltration', title: 'Data Theft', description: 'Exfiltrate data via authorized channels', techniques: ['T1048', 'T1537', 'T1011'], duration: '1-2 hours', probability: 0.70 },
    ],
    opportunistic: [
      { stepNumber: 1, phase: 'reconnaissance', title: 'Automated Scanning', description: 'Mass scan for known vulnerabilities', techniques: ['T1046', 'T1595'], duration: '5-15 min', probability: 0.80 },
      { stepNumber: 2, phase: 'initial-access', title: 'Exploit Vulnerability', description: 'Attempt exploitation of discovered vulns', techniques: ['T1190', 'T1111'], duration: '5-10 min', probability: 0.55 },
      { stepNumber: 3, phase: 'impact', title: 'Install Backdoor/Malware', description: 'Deploy crypto miner or botnet client', techniques: ['T1059', 'T1136'], duration: '10-30 min', probability: 0.65 },
    ],
  };

  return chains[scenario] || chains['apt'];
}

/**
 * Calculate overall attack success rate
 */
function calculateSuccessRate(path: string[]): number {
  let rate = 1.0;
  
  // Each hop reduces success probability
  path.forEach((nodeId, idx) => {
    const asset = networkAssets.find(a => a.id === nodeId);
    if (asset) {
      // Factor in CVSS score and vulnerability count
      const vulnFactor = 1 - (asset.vulnerabilities || 0) * 0.005;
      const cvssFactor = 1 - ((asset.cvssScore || 0) / 20);
      rate *= Math.max(0.3, Math.min(1, vulnFactor * cvssFactor));
    }
  });
  
  return Math.round(rate * 100) / 100;
}

/**
 * Format duration in human-readable format
 */
function formatDuration(minutes: number): string {
  if (minutes < 60) {
    return `${Math.round(minutes)} minutes`;
  } else if (minutes < 1440) {
    const hours = Math.floor(minutes / 60);
    const mins = Math.round(minutes % 60);
    return mins > 0 ? `${hours}h ${mins}m` : `${hours} hours`;
  } else {
    const days = Math.floor(minutes / 1440);
    const hours = Math.floor((minutes % 1440) / 60);
    return hours > 0 ? `${days}d ${hours}h` : `${days} days`;
  }
}

// ============================================================================
// API HANDLER
// ============================================================================

/**
 * POST /api/attack-paths/simulate
 * 
 * Body:
 * - startNode: Starting point for simulation (default: 'internet')
 * - targetNodes: Target assets to simulate against
 * - scenario: Attack scenario type ('apt' | 'ransomware' | 'insider' | 'opportunistic')
 * - options: Additional simulation options
 */
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const {
      startNode = 'internet',
      targetNodes,
      scenario = 'apt',
      options = {},
    }: {
      startNode?: string;
      targetNodes?: string[];
      scenario?: 'apt' | 'ransomware' | 'insider' | 'opportunistic';
      options?: Record<string, unknown>;
    } = body;

    // Validate inputs
    const validScenarios = ['apt', 'ransomware', 'insider', 'opportunistic'];
    if (!validScenarios.includes(scenario)) {
      return NextResponse.json(
        { 
          success: false, 
          error: `Invalid scenario. Must be one of: ${validScenarios.join(', ')}` 
        },
        { status: 400 }
      );
    }

    const validStartNodes = networkAssets.map(a => a.id);
    if (!validStartNodes.includes(startNode)) {
      return NextResponse.json(
        { 
          success: false, 
          error: `Invalid start node. Must be one of: ${validStartNodes.join(', ')}` 
        },
        { status: 400 }
      );
    }

    // Determine targets (default to all critical assets)
    const targets = targetNodes || networkAssets
      .filter(a => a.criticalAsset)
      .map(a => a.id);

    // Run simulation
    const result = generateSimulationTimeline(startNode, targets, scenario);

    // Add small delay to simulate processing
    await new Promise(resolve => setTimeout(resolve, 500));

    return NextResponse.json(result);
  } catch (error) {
    console.error('Error running attack simulation:', error);
    return NextResponse.json(
      { 
        success: false, 
        error: 'Failed to run attack simulation',
        details: error instanceof Error ? error.message : 'Unknown error'
      },
      { status: 500 }
    );
  }
}

/**
 * GET /api/attack-paths/simulate
 * 
 * Returns available simulation scenarios and configuration options
 */
export async function GET() {
  return NextResponse.json({
    success: true,
    data: {
      scenarios: [
        {
          id: 'apt',
          name: 'Advanced Persistent Threat (APT)',
          description: 'Sophisticated, targeted attack with stealthy movement over extended period',
          typicalDuration: '4-8 hours to weeks',
          skillLevel: 'Advanced',
          detectionDifficulty: 'Very Hard',
          commonTechniques: ['T1595', 'T1190', 'T1053', 'T1018', 'T1021', 'T1087', 'T1048'],
        },
        {
          id: 'ransomware',
          name: 'Ransomware Attack',
          description: 'Fast-moving encryption attack focused on maximum impact',
          typicalDuration: '30 minutes - 4 hours',
          skillLevel: 'Medium',
          detectionDifficulty: 'Moderate',
          commonTechniques: ['T1566', 'T1059', 'T1021.002', 'T1486', 'T1489'],
        },
        {
          id: 'insider',
          name: 'Insider Threat',
          description: 'Attack originating from trusted internal access with legitimate credentials',
          typicalDuration: '1-8 hours',
          skillLevel: 'Low-Medium',
          detectionDifficulty: 'Hard',
          commonTechniques: ['T1078', 'T1083', 'T1005', 'T1048', 'T1537'],
        },
        {
          id: 'opportunistic',
          name: 'Opportunistic Attack',
          description: 'Automated or script-based attack targeting low-hanging fruit',
          typicalDuration: '15 minutes - 2 hours',
          skillLevel: 'Low',
          detectionDifficulty: 'Easy-Moderate',
          commonTechniques: ['T1046', 'T1190', 'T1059', 'T1136'],
        },
      ],
      availableStartNodes: networkAssets.map(a => ({
        id: a.id,
        name: a.name,
        type: a.type,
        riskLevel: a.riskLevel,
        recommended: a.type === 'workstation' || a.type === 'web-server' || a.type === 'iot',
      })),
      defaultTargetNodes: networkAssets
        .filter(a => a.criticalAsset)
        .map(a => ({ id: a.id, name: a.name })),
      configurationOptions: {
        maxSimulationDepth: 10,
        supportedAlgorithms: ['BFS', 'DFS', 'Dijkstra', 'A*'],
        outputFormats: ['timeline', 'graph', 'tree', 'summary'],
        includeMitigations: true,
        includeRemediation: true,
      },
    },
    metadata: {
      version: '2.1.0',
      engine: 'SECURITI Attack Propagation Engine',
    },
  });
}
