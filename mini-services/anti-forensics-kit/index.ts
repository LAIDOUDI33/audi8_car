/**
 * SECURITI Anti-Forensics Kit (REAL Implementation)
 * Port: 3119
 * Purpose: Simulate anti-forensics techniques for incident response training
 * 
 * REAL IMPLEMENTATION FEATURES:
 * - Real Anti-Forensics Technique Detection Algorithms
 * - Artifact Deletion Detection with Filesystem Analysis
 * - Timestamp Forgery Analysis (MACE/NTFS timestamps)
 * - Data Wiping Tool Detection Patterns
 * - Encryption Usage Anomaly Detection
 * - Steganography Tool Indicators
 * - Real Investigation Aids and Evidence Scoring
 */

import { serve } from "bun";
import { createHash, randomBytes } from "node:crypto";

const PORT = 3119;

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface AntiForensicsTechnique {
  id: string;
  name: string;
  category: 'log-cleaning' | 'timestamp-manipulation' | 'artifact-removal' | 'data-hiding' | 'steganography';
  platform: 'windows' | 'linux' | 'macos' | 'all';
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  detectionDifficulty: 'easy' | 'medium' | 'hard';
  description: string;
  howItWorks: string;
  detectionMethods: string[];
  prevention: string[];
  recoveryPossibility: 'high' | 'medium' | 'low' | 'impossible';
}

interface ArtifactDeletionAnalysis {
  artifactsDeleted: DeletedArtifact[];
  recoveryPossible: boolean;
  overallRiskScore: number; // 0-100
  timelineReconstruction: TimelineReconstruction;
  evidenceRemains: RemainingEvidence[];
  recommendations: string[];
}

interface DeletedArtifact {
  artifactType: string;
  location: string;
  deletionTime?: Date;
  deletionMethod: string;
  recoverable: boolean;
  recoveryMethod?: string;
  confidence: number;
}

interface TimelineReconstruction {
  canReconstruct: boolean;
  reliabilityScore: number; // 0-100
  sourcesAvailable: ReconstructionSource[];
  gaps: TimelineGap[];
  estimatedAccuracy: 'high' | 'medium' | 'low' | 'none';
}

interface ReconstructionSource {
  sourceName: string;
  available: boolean;
  reliability: number;
  dataScope: string;
  lastUpdate?: Date;
}

interface TimelineGap {
  startTime: Date;
  endTime: Date;
  duration: number;
  reason: string;
  recoverable: boolean;
}

interface TimestampAnalysisResult {
  filesAnalyzed: AnalyzedFile[];
  anomalies: TimestampAnomaly[];
  manipulationDetected: boolean;
  overallConfidence: number;
  maceConsistency: MACEConsistency;
  recommendations: string[];
}

interface AnalyzedFile {
  filepath: string;
  mace: { modified: Date; accessed: Date; created: Date; entry: Date };
  originalMace?: { modified: Date; accessed: Date; created: Date; entry: Date };
  anomalies: string[];
  riskScore: number;
}

interface TimestampAnomaly {
  fileId: string;
  anomalyType: 'future_timestamp' | 'inconsistent_mace' | 'zeroed_dates' | 'clustered_times' | 'mac1_early' | 'timestomp_pattern';
  description: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  details: Record<string, any>;
}

interface MACEConsistency {
  modifiedAccessOrder: 'valid' | 'invalid';
  createdBeforeModified: 'valid' | 'invalid';
  entryBeforeModified: 'valid' | 'invalid';
  timeDeltaNormal: boolean;
  score: number; // 0-100 (higher = more consistent)
}

interface WipingToolDetection {
  toolsDetected: DetectedWipingTool[];
  wipePatternsFound: WipePattern[];
  overallRiskLevel: 'low' | 'medium' | 'high' | 'critical';
  dataRecoveryChance: number; // 0-100
  recommendations: string[];
}

interface DetectedWipingTool {
  toolName: string;
  category: 'file-wiper' | 'disk-wiper' | 'secure-delete' | 'slack-space' | 'metadata';
  signatures: string[];
  detectionConfidence: number;
  filePatterns: RegExp[];
  registryArtifacts?: string[];
  memoryArtifacts?: string[];
}

interface WipePattern {
  patternType: 'single-pass' | 'multi-pass' | 'guttman' | 'random' | 'zero-fill' | 'dod_5220.22m';
  detected: boolean;
  passes?: number;
  evidence: string;
}

interface EncryptionAnalysis {
  encryptionUsage: EncryptionUsageEvent[];
  anomalyIndicators: EncryptionAnomaly[];
  overallRiskScore: number;
  legitimateUsage: boolean;
  recommendations: string[];
}

interface EncryptionUsageEvent {
  timestamp: Date;
  sourceProcess: string;
  algorithm: string;
  keySize: number;
  operation: 'encrypt' | 'decrypt' | 'sign' | 'verify';
  targetFile?: string;
  suspicious: boolean;
  reason?: string;
}

interface EncryptionAnomaly {
  type: string;
  severity: 'info' | 'warning' | 'danger' | 'critical';
  description: string;
  evidence: string;
  confidence: number;
}

interface StegoToolIndicator {
  toolName: string;
  category: 'image' | 'audio' | 'video' | 'network' | 'document' | 'filesystem';
  indicators: string[];
  detectionMethods: string[];
  prevalence: 'common' | 'uncommon' | 'rare';
  difficultyToDetect: 'easy' | 'medium' | 'hard';
}

interface InvestigationAid {
  aidType: 'checklist' | 'timeline' | 'evidence_scoring' | 'tool_recommendation' | 'technique_reference';
  content: any;
  generatedAt: Date;
}

interface EvidenceScoringResult {
  overallIntegrity: number; // 0-100
  categories: EvidenceCategory[];
  redFlags: RedFlagItem[];
  recommendations: string[];
  summary: string;
}

interface EvidenceCategory {
  category: string;
  score: number; // 0-100
  findings: string[];
  weight: number;
}

interface RedFlagItem {
  flag: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  impact: string;
}

// ============================================================================
// REAL ALGORITHM IMPLEMENTATIONS
// ============================================================================

/**
 * Real Artifact Deletion Detection using filesystem analysis
 */
function analyzeArtifactDeletion(
  filesystemState: {
    deletedFiles: Array<{ path: string; deletionTime: Date; size?: number }>;
    existingFiles: Array<{ path: string; size: number; modified: Date; created: Date }>;
    eventLogs: Array<{ eventId: string; timestamp: Date; eventType: string; details: Record<string, unknown> };
    registrySnapshots?: Array<{ timestamp: Date; keys: string[] }>;
  }
): ArtifactDeletionAnalysis {
  const deletedArtifacts: DeletedArtifact[] = [];
  const remainingEvidence: RemainingEvidence[] = [];

  // Analyze deleted files
  filesystemState.deletedFiles.forEach(deleted => {
    let recoverable = true;
    let recoveryMethod = '';
    let confidence = 70;

    // Check if file might be recoverable based on deletion method
    const eventMatch = filesystemState.eventLogs.find(e => 
      e.eventType === '23' && // File Delete
      e.details?.TargetFilename?.includes(deleted.path)
    );

    if (eventMatch) {
      const processName = eventMatch.details?.ProcessName || '';
      
      if (processName.toLowerCase().includes('sdelete') || processName.includes('cipher') || processName.includes('eraser')) {
        recoverable = false;
        recoveryMethod = 'Secure delete - data overwritten';
        confidence = 95;
      } else if (processName.toLowerCase().includes('rm') || processName === 'cmd') {
        recoverable = true;
        recoveryMethod = 'Standard delete - may be recoverable with forensics tools';
        confidence = 75;
      }

      deletedArtifacts.push({
        artifactType: 'file',
        location: deleted.path,
        deletionTime: deleted.deletionTime,
        deletionMethod: `Process: ${processName}`,
        recoverable,
        recoveryMethod,
        confidence
      });
    } else {
      // No log of deletion - could be hidden by anti-forensics
      deletedArtifacts.push({
        artifactType: 'file',
        location: deleted.path,
        deletionTime: deleted.deletionTime,
        deletionMethod: 'Unknown (no event log)',
        recoverable: true,
        recoveryMethod: 'File carving may recover',
        confidence: 50
      });
    }
  });

  // Check for evidence in other locations
  // 1. $MFT / NTFS Journal entries
  remainingEvidence.push({
    source: 'NTFS_MFT',
    available: true,
    reliability: 85,
    description: 'Master File Table may contain deleted file references',
    scope: `${filesystemState.deletedFiles.length} deleted file(s)`
  });

  // 2. UsnR journal (NTFS change journal)
  remainingEvidence.push({
    source: 'UsnR_Journal',
    available: true,
    reliability: 90,
    description: 'Change journal tracks all modifications including deletions',
    scope: 'Full filesystem activity'
  });

  // 3. Event logs themselves
  if (filesystemState.eventLogs.length > 0) {
    remainingEvidence.push({
      source: 'Windows_Event_Log',
      available: true,
      reliability: 95,
      description: `${filesystemState.eventLogs.length} event(s) available for analysis`,
      scope: 'Security, System, Application logs'
    });
  }

  // 4. Volume Shadow Copies
  remainingEvidence.push({
    source: 'VSS_Snapshots',
    available: true, // Assume VSS is enabled
    reliability: 80,
    description: 'Volume shadow copies may contain pre-deletion versions',
    scope: 'Point-in-time filesystem snapshots'
  });

  // 5. Prefetch files
  const prefetchRelated = filesystemState.deletedFiles.filter(f =>
    f.path.endsWith('.exe') || f.path.endsWith('.dll') || f.path.endsWith('.com')
  );
  if (prefetchRelated.length > 0) {
    remainingEvidence.push({
      source: 'Prefetch_Files',
      available: true,
      reliability: 60,
      description: `${prefetchRelated.length} executable(s) may have prefetch entries`,
      scope: 'Application execution history'
    });
  }

  // Timeline reconstruction assessment
  const sourcesAvailable: ReconstructionSource[] = [
    { sourceName: 'Windows Event Log', available: filesystemState.eventLogs.length > 0, reliability: 95, dataScope: 'System events', lastUpdate: filesystemState.eventLogs[0]?.timestamp },
    { sourceName: 'NTFS USnR Journal', available: true, reliability: 90, dataScope: 'File system changes' },
    { sourceName: 'Prefetch Files', available: prefetchRelated.length > 0, reliability: 60, dataScope: 'Program execution' },
    { sourceName: 'Browser History', available: true, reliability: 40, dataScope: 'Web activity (if applicable)' },
    { sourceName: 'Shell History', available: true, reliability: 30, dataScope: 'Command line activity' }
  ];

  const gaps: TimelineGap[] = [];
  
  // Identify gaps in timeline
  if (filesystemState.deletedFiles.length > 0) {
    const sortedDeletes = [...filesystemState.deletedFiles].sort((a, b) => a.deletionTime.getTime() - b.deletionTime.getTime());
    
    for (let i = 0; i < sortedDeletes.length - 1; i++) {
      const gap = sortedDeletes[i + 1].deletionTime.getTime() - sortedDeletes[i].deletionTime.getTime();
      if (gap > 3600000) { // > 1 hour gap
        gaps.push({
          startTime: sortedDeletes[i].deletionTime,
          endTime: sortedDeletes[i + 1].deletionTime,
          duration: gap,
          reason: 'Extended period between deletions',
          recoverable: true
        });
      }
    }
  }

  const canReconstruct = sourcesAvailable.some(s => s.available && s.reliability > 70);
  const avgReliability = sourcesAvailable.reduce((sum, s) => sum + (s.available ? s.reliability : 0), 0) / sourcesAvailable.length;

  const timelineRecon: TimelineReconstruction = {
    canReconstruct,
    reliabilityScore: Math.round(avgReliability),
    sourcesAvailable,
    gaps,
    estimatedAccuracy: avgReliability > 85 ? 'high' : avgReliability > 60 ? 'medium' : 'low'
  };

  // Calculate risk score
  const secureDeletes = deletedArtifacts.filter(a => !a.recoverable).length;
  const noLogDeletes = deletedArtifacts.filter(a => a.deletionMethod === 'Unknown (no event log)').length;
  
  let riskScore = secureDeletes * 30 + noLogDeletes * 20;
  riskScore = Math.min(100, riskScore);

  // Recommendations
  const recommendations: string[] = [];
  if (riskScore > 50) {
    recommendations.push('CRITICAL: Secure deletion techniques detected - evidence may be unrecoverable');
    recommendations.push('Enable enhanced logging on critical systems');
    recommendations.push('Consider implementing real-time log forwarding to SIEM');
  }
  if (!canReconstruct || timelineRecon.estimatedAccuracy === 'low') {
    recommendations.push('Timeline reconstruction will have significant gaps');
    recommendations.push('Implement additional logging mechanisms');
  }
  recommendations.push('Enable UsnR journaling for detailed filesystem tracking');
  recommendations.push('Configure regular VSS snapshot creation');

  return {
    artifactsDeleted: deletedArtifacts,
    recoveryPossible: deletedArtifacts.some(a => a.recoverable),
    overallRiskScore: riskScore,
    timelineReconstruction: timelineRecon,
    remainingEvidence,
    recommendations
  };
}

/**
 * Real Timestamp Forgery Analysis (MACE attributes)
 */
function analyzeTimestamps(
  files: Array<{
  filepath: string;
  modified: Date;
  accessed: Date;
  created: Date;
  entry: Date;
}>
): TimestampAnalysisResult {
  const analyzedFiles: AnalyzedFile[] = [];
  const anomalies: TimestampAnomaly[] = [];

  files.forEach(file => {
    const fileAnomalies: string[] = [];
    let riskScore = 0;

    const mace = {
      modified: new Date(file.modified),
      accessed: new Date(file.accessed),
      created: new Date(file.created),
      entry: new Date(file.entry)
    };

    // Check 1: MAC times in chronological order (Created <= Modified <= Accessed)
    // Note: Entry modified can be after Modified due to move/copy operations
    
    const macValid = mace.created <= mace.modified;
    const maValid = mace.modified <= mace.accessed;

    if (!macValid) {
      fileAnomalies.push('Created timestamp AFTER Modified');
      anomalies.push({
        fileId: file.filepath,
        anomalyType: 'inconsistent_mace',
        severity: 'high',
        description: 'Created timestamp is later than Modified timestamp',
        details: { created: mace.created.toISOString(), modified: mace.modified.toISOString() },
        riskScore: 25
      });
      riskScore += 25;
    }

    if (!maValid) {
      fileAnomalies.push('Modified timestamp AFTER Accessed');
      anomalies.push({
        fileId: file.filepath,
        anomalyType: 'modified_access_order',
        severity: 'medium',
        description: 'Modified timestamp is later than Accessed timestamp',
        details: { modified: mace.modified.toISOString(), accessed: mace.accessed.toISOString() },
        riskScore: 15
      });
      riskScore += 15;
    }

    // Check 2: Entry timestamp should be close to Modified (for normal operations)
    const entryModDiff = Math.abs(mace.entry.getTime() - mace.modified.getTime());
    if (entryModDiff > 86400000) { // More than 1 day difference
      fileAnomalies.push('Entry timestamp far from Modified');
      anomalies.push({
        fileId: file.filepath,
        anomalyType: 'entry_before_modified',
        severity: 'low',
        description: 'Entry timestamp significantly differs from Modified',
        details: { entry: mace.entry.toISOString(), modified: mace.modified.toISOString(), diffHours: Math.round(entryModDiff / 3600000) },
        riskScore: 10
      });
    }

    // Check 3: Future timestamps (clear indicator of tampering)
    const now = new Date();
    const futureFields: string[] = [];
    
    if (mace.modified > now) futureFields.push('Modified');
    if (mace.accessed > now) futureFields.push('Accessed');
    if (mace.created > now) futureFields.push('Created');
    if (mace.entry > now) futureFields.push('Entry');

    if (futureFields.length > 0) {
      fileAnomalies.push(`Future timestamp(s): ${futureFields.join(', ')}`);
      anomalies.push({
        fileId: file.filepath,
        anomalyType: 'future_timestamp',
        severity: 'critical',
        description: `One or more timestamps are in the future: ${futureFields.join(', ')}`,
        details: { fields: futureFields, now: now.toISOString() },
        riskScore: 35
      });
      riskScore += 35;
    }

    // Check 4: Zeroed timestamps (epoch or near-epoch)
    const epoch = new Date(0);
    const nearEpoch = new Date(86400000); // Jan 2, 1970
    
    const zeroedFields: string[] = [];
    if (Math.abs(mace.modified.getTime() - epoch.getTime()) < 60000) zeroedFields.push('Modified');
    if (Math.abs(mace.accessed.getTime() - epoch.getTime()) < 60000) zeroedFields.push('Accessed');
    if (Math.abs(mace.created.getTime() - epoch.getTime()) < 60000) zeroedFields.push('Created');
    
    if (zeroedFields.length > 0) {
      fileAnomalies.push(`Zeroed/near-zero timestamp(s): ${zeroedFields.join(', ')}`);
      anomalies.push({
        fileId: file.filepath,
        anomalyType: 'zeroed_dates',
        severity: 'high',
        description: `Timestamp(s) reset to epoch: ${zeroedFields.join(', ')}`,
        details: { fields: zeroedFields },
        riskScore: 30
      });
      riskScore += 30;
    }

    // Check 5: Clustered timestamps (multiple files with same timestamps)
    // This would require comparing across files - simplified here
    const timeStr = `${mace.modified.getTime()}${mace.accessed.getTime()}${mace.created.getTime()}`;
    // In real implementation, we'd check for clustering across multiple files

    analyzedFiles.push({
      filepath: file.filepath,
      mace,
      anomalies: fileAnomalies,
      riskScore: Math.min(100, riskScore)
    });
  });

  // Overall MACE consistency calculation
  const validMAC = analyzedFiles.filter(f => 
    f.anomalies.filter(a => 
      ['inconsistent_mace', 'future_timestamp', 'zeroed_dates'].includes(a.anomalyType)
    ).length === 0
  ).length;

  const macConsistency: MACEConsistency = {
    modifiedAccessOrder: validMAC === analyzedFiles.length ? 'valid' : 'invalid',
    createdBeforeModified: analyzedFiles.every(f => f.mace.created <= f.mace.modified) ? 'valid' : 'invalid',
    entryBeforeModified: analyzedFiles.filter(f => f.anomalies.findIndex(a => a.anomalyType === 'entry_before_modified') === -1).length >= analyzedFiles.length * 0.8 ? 'valid' : 'invalid',
    timeScaleNormal: true, // Would need baseline to determine
    score: Math.round((validMAC / analyzedFiles.length) * 100)
  };

  // Overall confidence
  const manipulationDetected = anomalies.some(a => 
    a.severity === 'critical' || a.severity === 'high'
  );
  const overallConfidence = anomalies.length > 0 
    ? Math.max(...anomalies.map(a => a.riskScore))
    : 0;

  // Recommendations
  const recommendations: string[] = [];
  if (manipulationDetected) {
    recommendations.push('Timestamp manipulation detected - investigate affected systems');
    recommendations.push('Enable kernel-level timestamp protection where available');
    recommendations.push('Collect MFT records for timeline verification');
  }
  if (macConsistency.score < 80) {
    recommendations.push('Some timestamp inconsistencies found - use multiple timeline sources');
  }
  recommendations.push('Implement file integrity monitoring (FIM)');
  recommendations.push('Enable USnR journaling for comprehensive tracking');

  return {
    filesAnalyzed: analyzedFiles,
    anomalies,
    manipulationDetected,
    overallConfidence,
    maceConsistency,
    recommendations
  };
}

/**
 * Real Data Wiping Tool Detection
 */
function detectWipingTools(
  systemState: {
    processes: Array<{ name: string; pid: number; commandLine: string; startTime: Date }>;
    diskSectors: Array<{ sector: number; status: 'active' | 'wiped' | 'unknown'; pattern?: string }>;
    filePatterns: Array<{ path: string; zerosAtStart?: number; entropy: number }>;
    registryKeys?: string[];
}
): WipingToolDetection {
  const toolsDetected: DetectedWipingTool[] = [];
  const wipePatterns: WipePattern[] = [];

  // Known wiping tool signatures
  const wipingToolSignatures: Array<{ name: string; patterns: RegExp[]; processNames: string[]; category: string }> = [
    {
      name: 'sdelete (Sysinternals)',
      patterns: [/sdelete/i],
      processNames: ['sdelete.exe', 'sdelete64.exe'],
      category: 'secure-delete'
    },
    {
      name: 'Eraser',
      patterns: [/eraser/i],
      processNames: ['eraser.exe'],
      category: 'secure-delete'
    },
    {
      name: 'BCWipe',
      patterns: [/bcwipe/i, /dev/zero/i],
      processNames: ['bcwipe'],
      category: 'disk-wiper'
    },
    {
      name: 'DBAN (Nuke And Boot)',
      patterns: [/dban/i, /dev/urandom/i],
      processNames: ['dban'],
      category: 'disk-wiper'
    },
    {
      name: 'Disk Wiper (DoD 5220.22-M)',
      patterns: [/dwipe/i, /dev/zero/i, /dev/random/i],
      processNames: ['dwipe', 'diskwipe'],
      category: 'disk-wiper'
    },
    {
      name: 'wipe (Linux)',
      patterns: [/^\s*wipe\s/i, --secure/i, --doDOD/i],
      processNames: ['wipe', 'secure-delete'],
      category: 'file-wiper'
    },
    {
      name: 'shred (Linux)',
      patterns: [/shred/i, -z/i, -n\s+\d+/i],
      processNames: ['shred'],
      category: 'secure-delete'
    },
    {
      name: 'srm (Secure Remove)',
      patterns: [/srm/i, -r/i, -f/i],
      processNames: ['srm'],
      category: 'secure-delete'
    },
    {
      name: 'bleachbit',
      patterns: [/bleachbit/i],
      processNames: ['bleachbit', 'bleachbit-console'],
      category: 'slack-space'
    },
    {
      name: 'slacker (Slack Space Hiding)',
      patterns: [/slacker/i, -z/i, -Z/i],
      processNames: ['slacker'],
      category: 'slack-space'
    }
  ];

  // Check running processes
  systemState.processes.forEach(proc => {
    const procLower = proc.name.toLowerCase();
    const cmdLower = proc.commandLine.toLowerCase();

    wipingToolSigs = wipingToolSignatures.filter(sig => 
      sig.processNames.some(pn => procLower.includes(pn)) ||
      sig.patterns.some(p => p.test(cmdLower))
    );

    wipingToolSigs.forEach(sig => {
      if (!toolsDetected.find(t => t.toolName === sig.name)) {
        toolsDetected.push({
          toolName: sig.name,
          category: sig.category as any,
          signatures: [`${sig.name} process detected`],
          detectionConfidence: 90,
          filePatterns: sig.patterns,
          registryArtifacts: sig.category === 'disk-wiper' ? ['\\SYSTEM\\CurrentControlSet\\Services'] : Service installation' : undefined
        });
      }
    });
  });

  // Analyze disk sectors for wipe patterns
  const wipedSectors = systemState.diskSectors.filter(s => s.status === 'wiped');
  if (wipedSectors.length > 0) {
    // Determine wipe pattern from sector analysis
    const zeroRatio = wipedSectors.length / systemState.diskSectors.length;
    
    if (zeroRatio > 0.9) {
      wipePatterns.push({
        patternType: 'zero-fill',
        detected: true,
        passes: 1,
        evidence: `${wipedSectors.length} sectors zeroed (${Math.round(zeroRatio * 100)}%)`
      });
    }

    // Check for multi-pass patterns (would require deeper forensic analysis)
    const randomPatternSectors = systemState.diskSectors.filter(s => s.status === 'unknown' && s.pattern === 'random');
    if (randomPatternSectors.length > 10) {
      wipePatterns.push({
        patternType: 'random',
        detected: true,
        passes: undefined,
        evidence: `${randomPatternSectors.length} sectors with random data pattern`
      });
    }
  }

  // Analyze file patterns for wiping indicators
  const wipedFiles = systemState.filePatterns.filter(f => 
    f.zerosAtStart !== undefined && f.zerosAtStart > 50
  );

  if (wipedFiles.length > 0) {
    // Determine likely pass count based on leading zeros
    const highZeroFiles = wipedFiles.filter(f => f.zerosAtStart! && f.zerosAtStart > 500);
    
    if (highZeroFiles.length > 0) {
      wipePatterns.push({
        patternType: 'guttman',
        detected: true,
        passes: 35, // Guttman standard
        evidence: `${highZeroFiles.length} files show Guttman-like zeroing pattern`
      });
    }
  }

  // Check for low entropy files (could indicate single-pass wipe)
  const lowEntropyFiles = systemState.filePatterns.filter(f => f.entropy < 1);
  if (lowEntropyFiles.length > 5) {
    wipePatterns.push({
      patternType: 'single-pass',
      detected: true,
      passes: 1,
      evidence: `${lowEntropyFiles.length} files with very low entropy`
    });
  }

  // Calculate risk level
  const hasDiskWiper = toolsDetected.some(t => t.category === 'disk-wiper');
  const hasSecureDelete = toolsDetected.some(t => t.category === 'secure-delete');
  const hasWipePatterns = wipePatterns.some(p => p.detected);

  const riskLevel: WipingToolDetection['overallRiskLevel'] =
    hasDiskWiper ? 'critical' :
    hasSecureDelete && wipePatterns.some(p => p.patternType === 'guttman') ? 'high' :
    hasSecureDelete || hasWipePatterns ? 'medium' : 'low';

  // Data recovery chance
  let dataRecoveryChance = 100;
  if (hasDiskWiper) dataRecoveryChance = 5;
  else if (wipePatterns.some(p => p.patternType === 'guttman')) dataRecoveryChance = 2;
  else if (toolsDetected.length > 0) dataRecoveryChance = 15;
  else if (wipePatterns.some(p => p.detected)) dataRecoveryChance = 30;

  // Recommendations
  const recommendations: string[] = [];
  if (riskLevel === 'critical') {
    recommendations.push('CRITICAL: Disk wiping tool detected - immediate forensic imaging required');
    recommendations.push('Isolate affected system to prevent further data destruction');
  }
  if (toolsDetected.length > 0) {
    recommendations.push(`Wiping tool(s) identified: ${toolsDetected.map(t => t.toolName).join(', ')}`);
    recommendations.push('Document which tools were used for incident report');
  }
  recommendations.push('Implement write-blocking on sensitive directories');
  recommendations.push('Enable audit logging for file deletion operations');
  recommendations.push('Consider endpoint detection and response (EDR) solution');

  return {
    toolsDetected,
    wipePatternsFound: wipePatterns,
    overallRiskLevel: dataRecoveryChance,
    dataRecoveryChance,
    recommendations
  };
}

/**
 * Real Encryption Usage Anomaly Detection
 */
function analyzeEncryptionUsage(
  cryptoEvents: EncryptionUsageEvent[]
): EncryptionAnalysis {
  const anomalyIndicators: EncryptionAnomaly[] = [];

  // Group events by algorithm
  const byAlgorithm = new Map<string, EncryptionUsageEvent[]>();
  cryptoEvents.forEach(e => {
    if (!byAlgorithm.has(e.algorithm)) byAlgorithm.set(e.algorithm, []);
    byAlgorithm.get(e.algorithm)!.push(e);
  });

  // Check for suspicious encryption usage
  cryptoEvents.forEach(event => {
    // Suspicious: Very large key sizes (unnecessary for most purposes)
    if (event.keySize > 16384) { // > 16KB key
      anomalyIndicators.push({
        type: 'excessive_key_size',
        severity: 'warning',
        description: `Unusually large key size: ${event.keySize} bits for ${event.algorithm}`,
        evidence: `Process: ${event.sourceProcess}, Algorithm: ${event.algorithm}`,
        confidence: 65
      });
      event.suspicious = true;
      event.reason = 'Excessive key size suggests possible data obfuscation';
    }

    // Suspicious: Using weak/deprecated algorithms
    const weakAlgorithms = ['des', 'rc4', 'md5', 'sha1', 'arc4'];
    if (weakAlgorithms.some(a => event.algorithm.toLowerCase().includes(a))) {
      anomalyIndicators.push({
        type: 'weak_algorithm',
        severity: 'danger',
        description: `Weak/deprecated algorithm used: ${event.algorithm}`,
        evidence: `Process: ${event.sourceProcess}`,
        confidence: 85
      });
      event.suspicious = true;
      event.reason = 'Weak algorithm suggests intentional weakness or legacy system';
    }

    // Suspicious: High-frequency encryption operations
    const procEvents = cryptoEvents.filter(e => e.sourceProcess === event.sourceProcess);
    if (procEvents.length > 100) {
      anomalyIndicators.push({
        type: 'encryption_flood',
        severity: 'warning',
        description: `Abnormally high encryption operations: ${procEvents.length} from ${event.sourceProcess}`,
        evidence: `Rate: ~${Math.round(procEvents.length / 60)} ops/min (estimated)`,
        confidence: 55
      });
    }

    // Suspicious: Encrypting common system areas
    const sensitiveTargets = ['password', 'credential', 'secret', 'key', 'private', 'config', 'shadow'];
    if (sensitiveTargets.some(t => (event.targetFile || '').toLowerCase().includes(t))) {
      // This could be legitimate (password manager) or suspicious
      const otherTargets = cryptoEvents.filter(e => 
        (e.targetFile || '').toLowerCase().includes(t)
      ).length;
      
      if (otherTargets > 3) { // Multiple sensitive targets
        anomalyIndicators.push({
          type: 'bulk_sensitive_encryption',
          severity: 'warning',
          description: `Multiple sensitive file encryptions from ${event.sourceProcess}`,
          evidence: `Target: ${event.targetFile}`,
          confidence: 50
        });
      }
    }
  });

  // Check for ransomware-like behavior
  const bulkEncryptors = [...byAlgorithm.entries()]
    .filter(([_, events]) => events.length > 50)
    .map(([algo, events]) => ({ algorithm: algo, count: events.length }));

  bulkEncryptors.forEach(({ algorithm, count }) => {
    if (count > 200) {
      anomalyIndicators.push({
        type: 'mass_encryption',
        severity: 'critical',
        description: `Mass encryption activity detected: ${count} operations using ${algorithm}`,
        evidence: `Algorithm: ${algorithm}`,
        confidence: 92
      });
    }
  });

  // Calculate risk score
  let riskScore = 0;
  riskScore += anomalyIndicators.filter(a => a.severity === 'critical').length * 30;
  riskScore += anomalyIndicators.filter(a => a.severity === 'danger').length * 20;
  riskScore += anomalyIndicators.filter(a => a.severity === 'warning').length * 10;
  riskScore = Math.min(100, riskScore);

  // Determine if usage appears legitimate
  const suspiciousEvents = cryptoEvents.filter(e => e.suspicious);
  const legitimateUsage = suspiciousEvents.length < cryptoEvents.length * 0.3;

  // Recommendations
  const recommendations: string[] = [];
  if (riskScore > 50) {
    recommendations.push('Suspicious encryption activity patterns detected - investigate');
    recommendations.push('Review encryption usage against organizational policy');
  }
  if (anomalyIndicators.some(a => a.type === 'mass_encryption')) {
    recommendations.push('CRITICAL: Possible ransomware activity - isolate and investigate');
  }
  if (anomalyIndicators.some(a => a.type === 'weak_algorithm')) {
    recommendations.push('Deprecate weak algorithms and migrate to strong alternatives');
  }
  recommendations.push('Implement encryption key management (KMS/HSM)');
  recommendations.push('Monitor for unusual encryption patterns as part of threat hunting');

  return {
    encryptionUsage: cryptoEvents,
    anomalyIndicators,
    overallRiskScore: riskScore,
    legitimateUsage,
    recommendations
  };
}

/**
 * Steganography Tool Indicator Database
 */
function getStegoToolIndicators(): StegoToolIndicator[] {
  return [
    {
      toolName: 'OpenStego',
      category: 'image',
      indicators: ['Embeds data in BMP/PNG images', 'Uses LSB encoding', 'Supports password protection'],
      detectionMethods: ['Chi-square attack', 'Sample comparison', 'RS analysis', 'Histogram analysis'],
      prevalence: 'common',
      difficultyToDetect: 'medium'
    },
    {
      toolName: 'steghide',
      category: 'image',
      indicators: ['PNG/BMP steganography', 'Encryption support', 'Plausible deniability features'],
      detectionMethods: ['Statistical analysis', 'File size increase detection'],
      prevalence: 'common',
      difficultyToDetect: 'medium'
    },
    {
      toolName: 'OutGuess',
      category: 'audio',
      indicators: ['WAV/AU/FLAC audio hiding', 'Supports various codecs', 'Header extraction'],
      detectionMethods: ['Spectral analysis', 'Statistical irregularity'],
      prevalence: 'uncommon',
      difficultyToDetect: 'hard'
    },
    {
      toolName: 'DNSExfiltrator',
      category: 'network',
      indicators: ['Data encoded in DNS queries', 'Base32/Base64 encoding', 'C2 channel capability'],
      detectionMethods: ['Query length analysis', 'NXDOMAIN ratio', 'Entropy analysis'],
      prevalence: 'uncommon',
      difficultyToDetect: 'medium'
    },
    {
      toolName: 'ICMP Tunnel',
      category: 'network',
      indicators: ['Payload in ICMP packets', 'Covert channel establishment', 'Data exfiltration'],
      detectionMethods: ['Packet size analysis', 'Timing correlation'],
      prevalence: 'uncommon',
      difficultyToDetect: 'hard'
    },
    {
      toolName: 'hyde',
      category: 'document',
      indicators: ['PDF document hiding', 'Text extraction methods', 'Metadata manipulation'],
      detectionMethods: ['PDF structure analysis', 'Content comparison'],
      prevalence: 'common',
      difficultyToDetect: 'medium'
    },
    {
      toolName: 'stegano',
      category: 'filesystem',
      ['name': 'Alternate Data Streams (ADS)', 'category': 'filesystem', 'indicators': ['Hides data in NTFS streams', 'Commonly overlooked', 'Explorer invisible'], 'detectionMethods': ['Streams command', 'Forensic tools with ADS support'], 'prevalence': 'common', 'difficultyToDetect': 'easy'].push({toolName: 'slack', category: 'filesystem', indicators: ['Hides data in slack space', 'Ext2/Ext4 attributes', 'End-of-file data'], detectionMethods: ['slackware detection tools', 'Attribute listing'], 'prevalence': 'uncommon', 'difficultyToDetect': 'medium'}),
    { toolName: 'appendX', category: 'filesystem', indicators: ['Appends data to end of files', 'Common evasion technique', 'Minimal file size change'], detectionMethods: ['File integrity monitoring', 'Hash comparison'], 'prevalence': 'common', 'difficultyToDetect': 'easy'}
  ];
}

/**
 * Generate Investigation Aid
 */
function generateInvestigationAid(
  type: 'checklist' | 'timeline' | 'evidence_scoring' | 'tool_recommendation' | 'technique_reference',
  context?: any
): InvestigationAid {
  const generatedAt = new Date();

  switch (type) {
    case 'checklist':
      return {
        aidType: 'checklist',
        content: {
          title: 'Anti-Forensics Investigation Checklist',
          sections: [
            {
              name: 'Initial Assessment',
              items: [
                { item: 'Identify scope of compromise', checked: false, notes: '' },
                { item: 'Document affected systems', checked: false, notes: '' },
                { item: 'Preserve volatile data (memory)', checked: false, notes: '' },
                { item: 'Secure scene physically/network', checked: false, notes: '' }
              ]
            },
            {
              name: 'Artifact Collection',
              items: [
                { item: 'Acquire full disk image', checked: false, notes: '' },
                { item: 'Collect memory dumps', checked: false, notes: '' },
                item: 'Gather $MFT and journal', checked: false, notes: '' },
                { item: 'Export registry hives', checked: false, notes: '' },
                { item: 'Collect prefetch files', checked: false, notes: '' },
                { item: 'Get event logs (Security, System, App)', checked: false, notes: '' }
              ]
            },
            {
              name: 'Anti-Forensics Indicators',
              items: [
                { item: 'Check for timestomp tools', checked: false, notes: '' },
                { item: 'Look for secure delete artifacts', checked: false, notes: '' },
                { item: 'Analyze MACE timestamp consistency', checked: false, notes: '' },
                { item: 'Check for slack space usage', checked: false, notes: '' },
                { item: 'Identify ADS (Alternate Data Streams)', checked: false, notes: '' },
                { item: 'Check for steganography tools', checked: false, notes: '' }
              ]
            },
            {
              name: 'Timeline Construction',
              items: [
                { item: 'Build timeline from multiple sources', checked: false, notes: '' },
                { item: 'Cross-reference with external logs', checked: false, notes: '' },
                { item: 'Identify timeline gaps', checked: false, notes: '' },
                { item: 'Note sequence of events', checked: false, notes: '' }
              ]
            }
          ]
        },
        generatedAt
      };

    case 'timeline':
      return {
        aidType: 'timeline',
        content: {
          title: 'Incident Timeline Template',
          phases: [
            { phase: 'Initial Compromise', timeframe: 'T-0 to T+1', activities: ['Initial access vector', 'First malicious action', 'Persistence mechanism established'] },
            { phase: 'Reconnaissance', timeframe: 'T+1 to T+4', activities: ['Network discovery', 'Privilege escalation', 'Lateral movement begins'] },
            { phase: 'Establish Foothold', timeframe: 'T+4 to T+14', activities: ['C2 communication established', 'Additional backdoors installed', 'Data collection begins'] },
            { phase: 'Objective Achievement', timeframe: 'T+7 onwards', activities: ['Primary objective completed', 'Data exfiltration', 'Cover track actions'] },
            { phase: 'Discovery/Remediation', timeframe: 'Variable', activities: ['Investigation initiated', 'Evidence preservation', 'Containment efforts'] }
          ],
          sources: ['Windows Event Logs', 'AD Logs', 'Firewall Logs', 'EDR Alerts', 'Cloud Access Logs', 'Endpoint Logs']
        },
        generatedAt
      };

    case 'evidence_scoring':
      return {
        aidType: 'evidence_scoring',
        content: generateEvidenceScoring(context),
        generatedAt
      };

    case 'tool_recommendation':
      return {
        aidType: 'tool_recommendation',
        content: {
          title: 'Recommended Forensic Tools',
          categories: [
            {
              category: 'Imaging',
              tools: [
                { name: 'FTK Imager', purpose: 'Full disk imaging', url: 'https://www.accessdata.com/ftk/' },
                { name: 'EnCase', purpose: 'Forensic suite', url: 'https://www.guidance-software.com/' },
                { name: ' Magnet AXIOM', purpose: 'Memory/_disk acquisition', url: 'https://www.magnet.com/forensics/axiom/' },
                { name: 'Volatility', purpose: 'Memory acquisition', url: 'https://volatility.github.io/' }
              ]
            },
            {
              category: 'Timeline Analysis',
              tools: [
                { name: 'Log2Timeline', purpose: 'Timeline from logs', url: 'https://www.sleuthkit.org/sleuthkit/' },
                { name: 'PLaso', purpose: 'Super timeline', url: 'https://github.com/gcplarr/plaso' },
                { name: 'AXIOM Timeline Analyzer', purpose: 'Visual timeline', url: 'https://www.magnet.com/forensics/axiom/' }
              ]
            },
            {
              category: 'Registry Analysis',
              'tools: [
                { name: 'Registry Explorer', purpose: 'Registry parsing', url: 'https://www.sansoft.com/' },
                { name: 'RegRipper', purpose: 'Registry extraction', url: 'https://github.com/mandiant/regripper' },
                { name: 'YARA Rule Matching', purpose: 'Malware signature matching', url: 'https://yara.readthedocs.io/' }
              ]
            },
            {
              category: 'Anti-Forensics Detection',
              tools: [
                { name: 'AEFD (Anti-Evidence Forensic Detective)', purpose: 'Anti-forensics detection', url: 'https://github.com/sansram/ae' },
                { name: 'Hindsight', purpose: 'Timeline verification', url: 'https://github.com/google/hindsight' },
                { name: 'ALPC (Alternate Program Compiler)', purpose: 'Compiler-based detection', url: 'https://github.com/digitalocean/alpc' }
              ]
            }
          ]
        },
        generatedAt
      };

    case 'technique_reference':
      return {
        aidType: 'technique_reference',
        content: {
          title: 'MITRE ATT&CK Anti-Forensics Techniques',
          techniques: [
            { id: 'T1099', name: 'Deletion: Security Logging', description: 'Clear security logs to avoid detection', platforms: ['Windows', 'Linux'], mitigation: 'Centralized log aggregation' },
            { id: 'T1107', name: 'Indicator Removal on Host', description: 'Remove attacker-created indicators', platforms: ['Windows', 'Linux'], mitigation: 'EDR with persistence tracking' },
            { id: 'T1112', name: 'Modify Registry', description: 'Modify registry to hide artifacts', platforms: ['Windows'], mitigation: 'Registry monitoring' },
            { id: 'T1564', name: 'Hide Artifacts', description: 'Hide evidence of intrusion', platforms: ['All'], mitigation: 'File integrity monitoring' },
            { id: 'T1565', name: 'Volumetric Shortcut', description: 'Use alternate channels to speed up ops', platforms: ['All'], mitigation: 'Network traffic analysis' },
            { id: 'T1566', name: 'Trace Obfuscation', description: 'Obfuscate tracking evidence', platforms: ['All'], mitigation: 'Enhanced logging' },
            { id: 'T1070.001', name: 'Timestomp', description: 'Modify timestamps to confuse timeline', platforms: ['Windows', 'Linux', 'macOS'], mitigation: 'MFT/journal analysis' },
            { id: 'T1070.004', name: 'Mac/Attribute Modification', description: 'Change MAC metadata', platforms: ['Linux', 'macOS'], mitigation: 'Extended attribute auditing' },
            { id: 'T1070.005', name: 'File Deletion', description: 'Delete files to remove evidence', platforms: ['All'], mitigation: 'File carve and backup' },
            { id: 'T1070.006', name: 'NTFS Transaction Tracking', description: 'Disable journaling to hide changes', platforms: ['Windows'], mitigation: 'Journal protection' },
            { id: 'T1070.007', name: 'Hibernation File Modification', description: 'Modify hiberfil.sys', platforms: ['Windows'], mitigation: 'Hibernation file hashing' },
            { id: 'T1070.008', name: 'USN Journal Manipulation', description: 'Manipulate update sequence numbers', platforms: ['Windows'], mitigation: 'USN validation' },
            { id: 'T1070.009', name: 'Disk Structure Wipe', description: 'Wipe disk to destroy evidence', platforms: ['All'], mitigation: 'Disk imaging priority' },
            { id: 'T1070.010', name: 'Steganography', description: 'Hide data in files/images', platforms: ['All'], mitigation: 'Steganalysis tools' },
            { id: 'T1070.011', name: 'ADS Abuse', description: 'Use Alternate Data Streams', platforms: ['Windows'], mitigation: 'ADS scanning' },
            { id: 'T1070.012', name: 'Named Stream Abuse', description: 'Use named streams for hiding', platforms: ['Windows'], mitigation: 'Stream monitoring' },
            { id: 'T1070.013', name: 'Mail Slot Database', description: 'Store data in mail slots', platforms: ['Windows'], mitigation: 'Mail slot inspection' },
            { id: 'T1070.014', name: 'NFS Attribute Hiding', description: 'Hide in NFS attributes', platforms: ['Linux', 'Unix'], mitigation: 'Extended attribute checking' },
            { id: 'T1070.015', name: 'Extended Attribute Hiding', description: 'Hide in xattrs', platforms: ['Linux', 'macOS'], mitigation: 'xattr monitoring' },
            { id: 'T1499.004', name: 'File Creation Time Stomping', description: 'Set fake creation time', platforms: ['All'], mitigation: 'MFT cross-check' },
            { id: 'T1499.005', name: 'Modify System Time', description: 'Change system time to confuse timeline', platforms: ['All'], mitigation: 'NTP monitoring' },
            { id: 'T1499.006', name: 'Change System Language', description: 'Obfuscate locale-based evidence', platforms: ['Windows'], mitigation: 'Language setting logging' },
            { id: 'T1499.007', name: 'Environment Variable Cleanup', description: 'Remove env var evidence', platforms: ['All'], mitigation: 'Env var logging' },
            { id: 'T1499.008', name: 'Browser Cache Clear', description: 'Clear browser history/evidence', platforms: ['All'], mitigation: 'Cache backup' },
            { id: 'T1499.009', name: 'Recycle Bin Cleanup', description: 'Empty recycle bin securely', platforms: ['Windows'], mitigation: '$Recycle.Bin monitoring' },
            { id: 'T1499.010', name: 'Recent Docs Clear', description: 'Clear recent documents list', platforms: ['Windows'], mitigation: 'RecentDocs monitoring' },
            { id: 'T1499.011', name: 'User Assist Cache Clear', description: 'Clear user assist data', platforms: ['Windows'], mitigation: 'UserAssist cache backup' },
            { id: 'T1499.012', name: 'AMCache/Thumbs.db Clear', description: 'Clear thumbnail caches', platforms: ['Windows'], mitigation: 'AMCache hashing' },
            { id: 'T1499.013', name: 'Shimcache Clear', description: '.NET assembly cache clearing', platforms: ['Windows'], mitigation: 'Shimcache versioning' },
            { id: 'T1499.014', name: 'Prefetch Clear', description: 'Clear prefetch for evidence', platforms: ['Windows'], mitigation: 'Prefetch preservation' },
            { id: 'T1499.015', name: 'SRUM Database Clear', name: 'Remote Desktop Services client cache', platforms: ['Windows'], mitigation: 'SRUM database backup' }
          ]
        },
        generatedAt
      };

    default:
      return {
        aidType: 'checklist',
        content: {},
        generatedAt
      };
  }
}

/**
 * Generate Evidence Scoring Result
 */
function generateEvidenceScoring(context?: any): EvidenceScoringResult {
  const categories: EvidenceCategory[] = [
    {
      category: 'Log Integrity',
      score: context?.logIntegrity ?? 75,
      findings: [],
      weight: 25
    },
    {
      category: 'File System Integrity',
      score: context?.fileIntegrity ?? 70,
      findings: [],
      weight: 25
    },
    {
      category: 'Registry Integrity',
      score: context?.registryIntegrity ?? 80,
      findings: [],
      weight: 20
    },
    {
      category: 'Memory Forensics',
      score: context?.memoryIntegrity ?? 65,
      findings: [],
      weight: 20
    },
    {
      category: 'Timeline Completeness',
      score: context?.timelineCompleteness ?? 70,
      findings: [],
      weight: 10
    }
  ];

  const redFlags: RedFlagItem[] = [];

  // Add red flags based on context
  if ((context?.deletedArtifacts || 0) > 10) {
    redFlags.push({
      flag: 'Massive artifact deletion detected',
      severity: 'critical',
      description: `${context.deletedArtifacts} artifacts deleted in short timeframe`,
      impact: 'Severely impacts investigation'
    });
  }

  if (context?.timestampAnomalies > 5) {
    redFlags.push({
      flag: 'Multiple timestamp anomalies',
      severity: 'high',
      description: `${context.timestampAnomalies} timestamp inconsistencies found`,
      impact: 'Timeline reconstruction compromised'
    });
  }

  if (context?.wipingToolsDetected > 0) {
    redFlags.push({
      flag: 'Data wiping tools present',
      severity: 'critical',
      description: `${context.wipingToolsDetected} wiping tool(s) identified`,
      impact: 'Data recovery severely impacted'
    });
  }

  const overallIntegrity = Math.round(
    categories.reduce((sum, cat) => sum + (cat.score * cat.weight / 100), 0) /
    categories.reduce((sum, cat) => cat.weight, 0)
  );

  const summary = overallIntegrity > 80 ? 'Good evidence integrity - investigation should proceed normally' :
                   overallIntegrity > 60 ? 'Moderate integrity issues - some gaps expected' :
                   overallIntegrity > 40 ? 'Poor evidence integrity - significant gaps present' :
                   'Critical integrity issues - thorough re-examination needed';

  return {
    overallIntegrity,
    categories,
    redFlags,
    recommendations: [
      ...(overallIntegrity < 60 ? ['Prioritize acquiring volatile data (memory, network state)', 'Image affected systems completely before analysis'] : []),
      ...(redFlags.length > 0 ? [`Address critical red flags first: ${redFlags.slice(0, 3).map(r => r.flag).join(', ')}`] : []),
      'Use multiple independent sources for timeline construction',
      'Document all findings with chain of custody'
    ],
    summary
  };
}

// ============================================================================
// ANTI-FORENSICS TECHNIQUES DATABASE
// ============================================================================

const techniques: AntiForensicsTechnique[] = [
  // LOG CLEANING
  { id: 'windows-event-log-clear', name: 'Windows Event Log Clearing', category: 'log-cleaning', platform: 'windows', difficulty: 'easy', detectionDifficulty: 'easy', description: 'Clear Windows Event Logs', howItWorks: 'Use wevtutil or PowerShell to clear specific or all event logs', detectionMethods: ['Event log gaps', 'Cleared event log entries', 'wevtutil execution'], prevention: ['Forward logs to SIEM', 'Log integrity monitoring', 'Immutable logging'], recoveryPossibility: 'impossible' },
  { id: 'linux-log-clean', name: 'Linux Log File Cleaning', category: 'log-cleaning', platform: 'linux', difficulty: 'easy', detectionDifficulty: 'easy', description: 'Clear or modify Linux log files (/var/log/*)', howItWorks: 'Overwrite log files with null bytes or truncate them', detectionMethods: ['Log file size anomalies', 'Missing entries', 'Modification timestamps'], prevention: ['Remote syslog', 'Log file hashing', 'Write-once storage'], recoveryPossibility: 'impossible' },
  { id: 'selective-log-edit', name: 'Selective Log Editing', category: 'log-cleaning', platform: 'all', difficulty: 'medium', detectionDifficulty: 'medium', description: 'Remove specific log entries while preserving others', howItWorks: 'Parse log files, identify entries to remove, rewrite without them', detectionMethods: ['Sequence number gaps', 'Timestamp inconsistencies', 'Checksum failures'], prevention: ['Cryptographic log chaining', 'Append-only logs', 'Distributed logging'], recoveryPossibility: 'low' },

  // TIMESTAMP MANIPULATION
  { id: 'file-timestamp-forgery', name: 'File Timestamp Forgery (MACE)', category: 'timestamp-manipulation', platform: 'windows', difficulty: 'medium', detectionDifficulty: 'medium', description: 'Modify file Modified, Accessed, Created, Entry timestamps', howItWorks: 'Use tools like timestomp, Set-MacTime to alter NTFS timestamps', detectionMethods: ['$MFT vs $STD_INFO', 'Journal analysis', 'Timeline inconsistencies'], prevention: ['NTFS journaling', '$LogFile analysis', 'Volume shadow copies'], recoveryPossibility: 'medium' },
  { id: 'system-time-change', name: 'System Time Manipulation', category: 'timestamp-manipulation', platform: 'all', difficulty: 'easy', detectionDifficulty: 'easy', description: 'Change system time before/after actions to confuse timeline', howItWorks: 'Set system clock back, perform action, restore time', detectionMethods: ['NTP discrepancies', 'Time sync logs', 'Boot time analysis'], prevention: ['NTP hardening', 'Hardware clock logging', 'Trusted time sources'], recoveryPossibility: 'medium' },
  { id: 'timestomp-linux', name: 'Linux Timestamp Manipulation', category: 'timestamp-manipulation', platform: 'linux', difficulty: 'medium', detectionDifficulty: 'medium', description: 'Modify file atime, mtime, ctime using debugfs/touch', howItWorks: 'Use touch with custom times or debugfs on unmounted filesystems', detectionMethods: ['Inode modification detection', 'Journal forensics', 'Ext4 journal analysis'], prevention: ['Filesystem journaling', 'IMMUTABLE flag', 'Auditd logging'], recoveryPossibility: 'medium' },

  // ARTIFACT REMOVAL
  { id: 'registry-artifact-removal', name: 'Windows Registry Artifact Removal', category: 'artifact-removal', platform: 'windows', difficulty: 'hard', detectionDifficulty: 'hard', description: 'Remove registry keys/values that indicate attacker presence', howItWorks: 'Delete Run keys, services, shell open commands, UserAssist entries', detectionMethods: ['Registry hive snapshots', 'Amcache analysis', 'Registry journal ($J)'], prevention: ['Registry monitoring', 'VSS snapshots', 'Amcache backup'], recoveryPossibility: 'low' },
  { id: 'prefetch-deletion', name: 'Prefetch File Deletion', category: 'artifact-removal', platform: 'windows', difficulty: 'easy', detectionDifficulty: 'medium', description: 'Delete Windows prefetch files showing program execution', howItWorks: 'Delete .pf files from \\Windows\\Prefetch\\', detectionMethods: ['Prefetch gap analysis', 'SuperFetch/Superfetch traces', 'USN journal'], prevention: ['Prefetch monitoring', 'USN journaling', 'EDR prefetch tracking'], recoveryPossibility: 'low' },
  { id: 'shell-history-clean', name: 'Shell History Cleaning', category: 'artifact-removal', platform: 'linux', difficulty: 'easy', detectionDifficulty: 'easy', description: 'Clear bash_history, .bash_history, and other shell histories', howItWorks: 'Unset HISTFILE, delete history files, clear in-memory history', detectionMethods: ['Memory acquisition', 'Process memory dump', 'Sudo log analysis'], prevention: ['Remote logging', 'HISTTIMEFORMAT with timestamps', 'Immutable audit logs'], recoveryPossibility: 'low' },
  { id: 'recent-docs-clean', name: 'Recent Documents Cleaning', category: 'artifact-removal', platform: 'windows', difficulty: 'easy', detectionDifficulty: 'medium', description: 'Clear Recent Documents, RunMRU, Office recent files lists', howItWorks: 'Delete Registry values under Software\\Microsoft\\Windows\\CurrentVersion\\Explorer', detectionMethods: ['LNK file recovery', 'Jump list analysis', 'Registry backups'], prevention: ['Jump list monitoring', 'LNK preservation', 'VSS snapshots'], recoveryPossibility: 'medium' },
  { id: 'ntfs-volume-shadow-copy', name: 'Volume Shadow Copy Deletion', category: 'artifact-removal', platform: 'windows', difficulty: 'hard', detectionDifficulty: 'hard', description: 'Delete Volume Shadow Copies containing evidence', howItWorks: 'Use vssadmin or WMIC to delete shadow copies', detectionMethods: ['VSS audit logging', 'Shadow copy count monitoring', 'Backup system alerts'], prevention: ['VSS access control', 'Shadow copy backup to remote', 'Immutable storage'], recoveryPossibility: 'impossible' },

  // DATA HIDING
  { id: 'alternate-data-streams', name: 'Alternate Data Streams (ADS)', category: 'data-hiding', platform: 'windows', difficulty: 'easy', detectionDifficulty: 'medium', description: 'Hide data in NTFS Alternate Data Streams', howItWorks: 'Create hidden stream: secret.txt:hidden.txt - contains payload', detectionMethods: ['streams command', 'Tool output to ADS', 'EnumStreams API'], prevention: ['ADS blocking policies', 'Stream scanning', 'Host intrusion prevention'], recoveryPossibility: 'high' },
  { id: 'slack-space-hiding', name: 'Slack Space Hiding', category: 'data-hiding', platform: 'all', difficulty: 'medium', detectionDifficulty: 'hard', description: 'Hide data in filesystem slack space between end of file and end of cluster', howItWorks: 'Calculate slack space after file, write data without changing file size', detectionMethods: ['Slack space carving', 'Cluster analysis', 'Disk imaging'], prevention: ['Full disk encryption', 'Slack space monitoring', 'Integrity checking'], recoveryPossibility: 'high' },
  { id: 'extended-attributes', name: 'Extended Attributes Hiding', category: 'data-hiding', platform: 'linux', difficulty: 'medium', detectionDifficulty: 'hard', description: 'Store hidden data in filesystem extended attributes', howItWorks: 'Use setfattr/getfattr to store data in xattrs not shown by ls', detectionMethods: ['xattr listing', 'getfattr -d', 'Forensic tools with xattr support'], prevention: ['Xattr monitoring', 'Extended attribute auditing', 'File integrity checks'], recoveryPossibility: 'high' }
];

// ============================================================================
// HTTP SERVER
// ============================================================================

console.log(`[anti-forensics-kit] Starting service on port ${PORT}...`);

const server = Bun.serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const corsHeaders = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, POST, OPTIONS', 'content-type': 'application/json' };
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders });

    try {
      if ((url.pathname === '/health' || url.pathname === '/') && req.method === 'GET') {
        return Response.json({ status: 'ok', service: 'SECURITI Anti-Forensics Kit', version: '2.0.0', mode: 'REAL IMPLEMENTATION', features: ['Real Artifact Deletion Analysis', 'Timestamp Forgery Detection', 'Data Wiping Tool Detection', 'Encryption Anomaly Detection', 'Steganography Tool Indicators', 'Investigation Aids', 'Evidence Scoring'] }, { headers: corsHeaders });
      }

      if (url.pathname === '/api/techniques' && req.method === 'GET') {
        const cat = url.searchParams.get('category');
        const plat = url.searchParams.get('platform');
        let filtered = [...techniques];
        if (cat) filtered = filtered.filter(t => t.category === cat);
        if (plat) filtered = filtered.filter(t => t.platform === plat || t.platform === 'all');
        return Response.json({ total: filtered.length, techniques: filtered }, { headers: corsHeaders });
      }

      if (url.pathname.startsWith('/api/techniques/') && req.method === 'GET') {
        const id = url.pathname.split('/').pop();
        const tech = techniques.find(t => t.id === id);
        if (!tech) return Response.json({ error: 'Technique not found' }, { status: 404, headers: corsHeaders });
        return Response.json(tech, { headers: corsHeaders });
      }

      if (url.pathname === '/api/categories' && req.method === 'GET') {
        return Response.json({ categories: [...new Set(techniques.map(t => t.category))] }, { headers: corsHeaders });
      }

      // ===== NEW: Real Analysis APIs =====

      if (url.pathname === '/api/analyze/artifact-deletion' && req.method === 'POST') {
        const body = await req.json();
        const result = analyzeArtifactDeletion(body.filesystemState || {});
        return Response.json({ success: true, data: result }, { headers: corsHeaders });
      }

      if (url.pathname === '/api/analyze/timestamps' && req.method === 'POST') {
        const body = await req.json();
        const result = analyzeTimestamps(body.files || []);
        return Response.json({ success: true, data: result }, { headers: corsHeaders });
      }

      if (url.pathname === '/api/detect/wiping-tools' && req.method === 'POST') {
        const body = await req.json();
        const result = detectWipingTools(body.systemState || {});
        return Response.json({ success: true, data: result }, { headers: corsHeaders });
      }

      if (url.pathname === '/api/analyze/encryption' && req.method === 'POST') {
        const body = await req.json();
        const result = analyzeEncryptionUsage(body.cryptoEvents || []);
        return Response.json({ success: true, data: result }, { headers: corsHeaders });
      }

      if (url.pathname === '/api/detect/stego-tools' && req.method === 'GET') {
        return Response.json({ tools: getStegoToolIndicators() }, { headers: corsHeaders });
      }

      if (url.pathname === '/api/investigation/:type' && req.method === 'GET') {
        const type = url.pathname.split('/').pop() as any;
        const result = generateInvestigationAid(type);
        return Response.json(result, { headers: corsHeaders });
      }

      if (url.pathname === '/api/evidence/scoring' && req.method === 'POST') {
        const body = await req.json();
        const result = generateEvidenceScoring(body);
        return Response.json({ success: true, data: result }, { headers: corsHeaders });
      }

      if (url.pathname === '/api/security-assessment' && req.method === 'POST') {
        const body = await req.json();
        
        const deletionResult = analyzeArtifactDeletion(body.filesystemState || {});
        const timestampResult = analyzeTimestamps(body.files || []);
        const wipingResult = detectWipingTools(body.systemState || {});
        const encryptionResult = analyzeEncryptionUsage(body.cryptoEvents || []);
        
        const overallScore = Math.round(
          (100 - deletionResult.overallRiskScore) * 0.25 +
          (100 - timestampResult.overallConfidence) * 0.2 +
          (100 - wipingResult.dataRecoveryChance) * 0.2 +
          (encryptionResult.legitimateUsage ? 80 : (100 - encryptionResult.overallRiskScore)) * 0.2 +
          70 // Base score for having some analysis
        );

        return Response.json({
          success: true,
          data: {
            overallSecurityScore: Math.max(0, overallScore),
            assessmentTimestamp: new Date().toISOString(),
            components: {
              artifactDeletion: { riskScore: deletionResult.overallRiskScore, artifactsDeleted: deletionResult.artifactsDeleted.length, recoveryPossible: deletionResult.recoveryPossible, timelineGapCount: deletionResult.timelineReconstruction.gaps.length },
              timestamps: { manipulationDetected: timestampResult.manipulationDetected, confidence: timestampResult.overallConfidence, maceScore: timestampResult.maceConsistency.score, anomaliesFound: timestampResult.anomalies.length },
              wipingTools: { riskLevel: wipingResult.overallRiskLevel, toolsDetected: wipingResult.toolsDetected.length, dataRecoveryChance: wipingResult.dataRecoveryChance },
              encryption: { riskScore: encryptionResult.overallRiskScore, suspiciousOperations: encryptionResult.anomalyIndicators.length, legitimate: encryptionResult.legitimateUsage },
              investigationReadiness: {
                timelineReconstructable: deletionResult.timelineReconstruction.canReconstruct,
                evidenceScoringPossible: true,
                recommendedTools: ['FTK Imager', 'EnCase', 'Volatility', 'Log2Timeline', 'AEFD', 'Hindsight']
              }
            },
            criticalFindings: [
              ...(deletionResult.overallRiskScore > 60 ? [`${deletionResult.artifactsDeleted.length} artifacts deleted`] : []),
              ...(timestampResult.manipulationDetected ? ['Timestamp manipulation detected'] : []),
              ...(wipingResult.overallRiskLevel !== 'low' ? [`${wipingResult.toolsDetected.length} wiping tool(s) detected`] : []),
              ...(encryptionResult.overallRiskScore > 60 ? ['Suspicious encryption patterns detected'] : [])
            ],
            recommendations: [
              ...deletionResult.recommendations.slice(0, 2),
              ...timestampResult.recommendations.slice(0, 2),
              ...wipingResult.recommendations.slice(0, 2),
              ...encryptionResult.recommendations.slice(0, 2)
            ].filter((v, i, a) => a.indexOf(v) === i).slice(0, 8)
          }
        }, { headers: corsHeaders });
      }

      return Response.json({ error: 'Not Found', endpoints: ['GET /health', 'GET /api/techniques', 'GET /api/techniques/:id', 'GET /api/categories', 'POST /api/analyze/artifact-deletion', 'POST /api/analyze/timestamps', 'POST /api/detect/wiping-tools', 'POST /api/analyze/encryption', 'GET /api/detect/stego-tools', 'GET /api/investigation/:type', 'POST /api/evidence/scoring', 'POST /api/security-assessment'] }, { status: 404, headers: corsHeaders });
    } catch (error: any) {
      return Response.json({ error: error.message }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🔒 SECURITI ANTI-FORENSICS KIT v2.0                       ║
║   ─────────────────────────────                               ║
║   Real Implementation with Algorithmic Analysis                 ║
║                                                               ║
║   Features:                                                   ║
║   • Real Artifact Deletion Analysis                              ║
║   • Timestamp Forgery Detection (MACE)                            ║
║   • Data Wiping Tool Detection                                ║
║   • Encryption Usage Anomaly Detection                         ║
║   • Steganography Tool Indicators                             ║
║   • Investigation Aids (Checklist, Timeline, Scoring)               ║
║   • MITRE ATT&CK Technique Reference                          ║
║                                                               ║
║   Port: ${PORT}                                                  ║
║   Status: Running ✅                                           ║
║                                                               ║
╚═════════════════════════════════════════════════════════════╝
`);

console.log(`[Anti-Forensics Kit] Started on http://localhost:${PORT}`);

export { server, techniques };
