// ============================================================================
// C2 Framework Lite - MITRE ATT&CK Tactic Definitions
// For Authorized Security Testing and Blue Team Training
// ============================================================================

import type { MitreTacticId } from '../types.js';

export interface TacticDefinition {
  id: MitreTacticId;
  name: string;
  description: string;
  color: string; // For UI display
  objectives: string[];
}

/**
 * Complete MITRE ATT&CK Tactics definitions
 */
export const MITRE_TACTICS: Record<MitreTacticId, TacticDefinition> = {
  TA0001: {
    id: 'TA0001',
    name: 'Initial Access',
    description: 'The adversary is trying to get into your network.',
    color: '#8B0000', // Dark red
    objectives: [
      'Gain initial foothold in target environment',
      'Establish persistent access vector',
      'Bypass perimeter defenses'
    ]
  },
  TA0002: {
    id: 'TA0002',
    name: 'Execution',
    description: 'The adversary is trying to run malicious code.',
    color: '#FF6600', // Orange
    objectives: [
      'Run adversary-controlled code on target',
      'Achieve specific objectives through execution',
      'Leverage system tools and interpreters'
    ]
  },
  TA0003: {
    id: 'TA0003',
    name: 'Persistence',
    description: 'The adversary is trying to maintain their foothold.',
    color: '#FFD700', // Gold
    objectives: [
      'Maintain access across reboots',
      'Ensure automatic reconnection',
      'Survive system changes and cleanup'
    ]
  },
  TA0004: {
    id: 'TA0004',
    name: 'Privilege Escalation',
    description: 'The adversary is trying to gain higher-level permissions.',
    color: '#9932CC', // Dark orchid
    objectives: [
      'Obtain elevated permissions',
      'Access protected resources',
      'Enable further attack paths'
    ]
  },
  TA0005: {
    id: 'TA0005',
    name: 'Defense Evasion',
    description: 'The adversary is trying to avoid being detected.',
    color: '#006400', // Dark green
    objectives: [
      'Avoid security tool detection',
      'Hide malicious artifacts',
      'Blend in with legitimate activity'
    ]
  },
  TA0006: {
    id: 'TA0006',
    name: 'Credential Access',
    description: 'The adversary is trying to steal account names and passwords.',
    color: '#4682B4', // Steel blue
    objectives: [
      'Obtain valid credentials',
      'Access authentication material',
      'Enable lateral movement options'
    ]
  },
  TA0007: {
    id: 'TA0007',
    name: 'Discovery',
    description: 'The adversary is trying to figure out your environment.',
    color: '#708090', // Slate gray
    objectives: [
      'Map target environment',
      'Identify valuable targets',
      'Understand security controls'
    ]
  },
  TA0008: {
    id: 'TA0008',
    name: 'Lateral Movement',
    description: 'The adversary is trying to move through your environment.',
    color: '#8B4513', // Saddle brown
    objectives: [
      'Move between systems',
      'Access additional resources',
      'Expand control over network'
    ]
  },
  TA0009: {
    id: 'TA0009',
    name: 'Collection',
    description: 'The adversary is trying to gather data of interest to their goal.',
    color: '#DC143C', // Crimson
    objectives: [
      'Identify data of interest',
      'Gather target information',
      'Consolidate collected data'
    ]
  },
  TA0010: {
    id: 'TA0010',
    name: 'Exfiltration',
    description: 'The adversary is trying to steal data.',
    color: '#00008B', // Dark blue
    objectives: [
      'Transfer data out of environment',
      'Avoid exfiltration detection',
      'Maintain data integrity during transfer'
    ]
  },
  TA0011: {
    id: 'TA0011',
    name: 'Command and Control',
    description: 'The adversary is trying to communicate with compromised systems to control them.',
    color: '#4B0082', // Indigo
    objectives: [
      'Establish communication channel',
      'Maintain C2 infrastructure',
      'Enable remote control capabilities'
    ]
  },
  TA0012: {
    id: 'TA0012',
    name: 'Impact',
    description: 'The adversary is trying to manipulate, interrupt, or destroy your systems and data.',
    color: '#000000', // Black
    objectives: [
      'Disrupt business operations',
      'Destroy critical systems',
      'Cause maximum damage'
    ]
  },
  TA0043: {
    id: 'TA0043',
    name: 'Reconnaissance',
    description: 'The adversary is actively looking for information to use in future operations.',
    color: '#556B2F', // Dark olive green
    objectives: [
      'Gather preliminary intelligence',
      'Identify potential targets',
      'Plan attack approach'
    ]
  }
};

/**
 * Get tactic by ID
 */
export function getTacticById(id: MitreTacticId): TacticDefinition | undefined {
  return MITRE_TACTICS[id];
}

/**
 * Get all tactics as array
 */
export function getAllTactics(): TacticDefinition[] {
  return Object.values(MITRE_TACTICS);
}

/**
 * Get tactics by category (offensive/defensive focus)
 */
export interface TacticCategory {
  offensive: TacticDefinition[];
  defensive: TacticDefinition[];
}

export function categorizeTactics(): TacticCategory {
  const offensive = [
    MITRE_TACTICS.TA0001, // Initial Access
    MITRE_TACTICS.TA0002, // Execution
    MITRE_TACTICS.TA0004, // Privilege Escalation
    MITRE_TACTICS.TA0005, // Defense Evasion
    MITRE_TACTICS.TA0006, // Credential Access
    MITRE_TACTICS.TA0008, // Lateral Movement
    MITRE_TACTICS.TA0009, // Collection
    MITRE_TACTICS.TA0010, // Exfiltration
    MITRE_TACTICS.TA0011, // Command and Control
    MITRE_TACTICS.TA0012, // Impact
  ];
  
  const defensive = [
    MITRE_TACTICS.TA0003, // Persistence (important for detection)
    MITRE_TACTICS.TA0007, // Discovery (blue team visibility)
    MITRE_TACTICS.TA0043, // Reconnaissance
  ];
  
  return { offensive, defensive };
}
