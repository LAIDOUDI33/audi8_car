/**
 * SECURITI Anti-Forensics Kit
 * Port: 3119
 * Purpose: Simulate anti-forensics techniques for incident response training
 */

const PORT = 3119;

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

const techniques: AntiForensicsTechnique[] = [
  // LOG CLEANING
  {
    id: 'windows-event-log-clear',
    name: 'Windows Event Log Clearing',
    category: 'log-cleaning',
    platform: 'windows',
    difficulty: 'easy',
    detectionDifficulty: 'easy',
    description: 'Clear Windows Event Logs (Security, System, Application)',
    howItWorks: 'Use wevtutil or PowerShell to clear specific or all event logs',
    detectionMethods: ['Event log gaps', 'Cleared event log entries', 'wevtutil execution'],
    prevention: ['Forward logs to SIEM', 'Log integrity monitoring', 'Immutable logging'],
    recoveryPossibility: 'impossible'
  },
  {
    id: 'linux-log-clean',
    name: 'Linux Log File Cleaning',
    category: 'log-cleaning',
    platform: 'linux',
    difficulty: 'easy',
    detectionDifficulty: 'easy',
    description: 'Clear or modify Linux log files (/var/log/*)',
    howItWorks: 'Overwrite log files with null bytes or truncate them',
    detectionMethods: ['Log file size anomalies', 'Missing entries', 'Modification timestamps'],
    prevention: ['Remote syslog', 'Log file hashing', 'Write-once storage'],
    recoveryPossibility: 'impossible'
  },
  {
    id: 'selective-log-edit',
    name: 'Selective Log Editing',
    category: 'log-cleaning',
    platform: 'all',
    difficulty: 'medium',
    detectionDifficulty: 'medium',
    description: 'Remove specific log entries while preserving others',
    howItWorks: 'Parse log files, identify entries to remove, rewrite without them',
    detectionMethods: ['Sequence number gaps', 'Timestamp inconsistencies', 'Checksum failures'],
    prevention: ['Cryptographic log chaining', 'Append-only logs', 'Distributed logging'],
    recoveryPossibility: 'low'
  },
  
  // TIMESTAMP MANIPULATION
  {
    id: 'file-timestamp-forgery',
    name: 'File Timestamp Forgery (MACE)',
    category: 'timestamp-manipulation',
    platform: 'windows',
    difficulty: 'medium',
    detectionDifficulty: 'medium',
    description: 'Modify file Modified, Accessed, Created, Entry timestamps',
    howItWorks: 'Use tools like timestomp, Set-MacTime to alter NTFS timestamps',
    detectionMethods: ['$MFT timestamp vs $STD_INFO', 'Journal analysis', 'Timeline inconsistencies'],
    prevention: ['NTFS journaling', '$LogFile analysis', 'Volume shadow copies'],
    recoveryPossibility: 'medium'
  },
  {
    id: 'system-time-change',
    name: 'System Time Manipulation',
    category: 'timestamp-manipulation',
    platform: 'all',
    difficulty: 'easy',
    detectionDifficulty: 'easy',
    description: 'Change system time before/after actions to confuse timeline',
    howItWorks: 'Set system clock back, perform action, restore time',
    detectionMethods: ['NTP discrepancies', 'Time sync logs', 'Boot time analysis'],
    prevention: ['NTP hardening', 'Hardware clock logging', 'Trusted time sources'],
    recoveryPossibility: 'medium'
  },
  {
    id: 'timestomp-linux',
    name: 'Linux Timestamp Manipulation',
    category: 'timestamp-manipulation',
    platform: 'linux',
    difficulty: 'medium',
    detectionDifficulty: 'medium',
    description: 'Modify file atime, mtime, ctime using debugfs/touch',
    howItWorks: 'Use touch with custom times or debugfs on unmounted filesystems',
    detectionMethods: ['Inode modification detection', 'Journal forensics', 'Ext4 journal analysis'],
    prevention: ['Filesystem journaling', 'IMMUTABLE flag', 'Auditd logging'],
    recoveryPossibility: 'medium'
  },

  // ARTIFACT REMOVAL
  {
    id: 'registry-artifact-removal',
    name: 'Windows Registry Artifact Removal',
    category: 'artifact-removal',
    platform: 'windows',
    difficulty: 'hard',
    detectionDifficulty: 'hard',
    description: 'Remove registry keys/values that indicate attacker presence',
    howItWorks: 'Delete Run keys, services, shell open commands, UserAssist entries',
    detectionMethods: ['Registry hive snapshots', 'Amcache analysis', 'Registry journal ($J)'],
    prevention: ['Registry monitoring', 'VSS snapshots', 'Amcache backup'],
    recoveryPossibility: 'low'
  },
  {
    id: 'prefetch-deletion',
    name: 'Prefetch File Deletion',
    category: 'artifact-removal',
    platform: 'windows',
    difficulty: 'easy',
    detectionDifficulty: 'medium',
    description: 'Delete Windows prefetch files showing program execution',
    howItWorks: 'Delete .pf files from \\Windows\\Prefetch\\',
    detectionMethods: ['Prefetch gap analysis', 'SuperFetch/Superfetch traces', 'USN journal'],
    prevention: ['Prefetch monitoring', 'USN journaling', 'EDR prefetch tracking'],
    recoveryPossibility: 'low'
  },
  {
    id: 'shell-history-clean',
    name: 'Shell History Cleaning',
    category: 'artifact-removal',
    platform: 'linux',
    difficulty: 'easy',
    detectionDifficulty: 'easy',
    description: 'Clear bash_history, .bash_history, and other shell histories',
    howItWorks: 'Unset HISTFILE, delete history files, clear in-memory history',
    detectionMethods: ['Memory acquisition', 'Process memory dump', 'Sudo log analysis'],
    prevention: ['Remote logging', 'HISTTIMEFORMAT with timestamps', 'Immutable audit logs'],
    recoveryPossibility: 'low'
  },
  {
    id: 'recent-docs-clean',
    name: 'Recent Documents Cleaning',
    category: 'artifact-removal',
    platform: 'windows',
    difficulty: 'easy',
    detectionDifficulty: 'medium',
    description: 'Clear Recent Documents, RunMRU, Office recent files lists',
    howItWorks: 'Delete Registry values under Software\\Microsoft\\Windows\\CurrentVersion\\Explorer',
    detectionMethods: ['LNK file recovery', 'Jump list analysis', 'Registry backups'],
    prevention: ['Jump list monitoring', 'LNK preservation', 'VSS snapshots'],
    recoveryPossibility: 'medium'
  },

  // DATA HIDING
  {
    id: 'alternate-data-streams',
    name: 'Alternate Data Streams (ADS)',
    category: 'data-hiding',
    platform: 'windows',
    difficulty: 'easy',
    detectionDifficulty: 'medium',
    description: 'Hide data in NTFS Alternate Data Streams',
    howItWorks: 'Create hidden stream: secret.txt:hidden.txt - contains payload',
    detectionMethods: ['Streams command', 'Tool output to ADS', 'EnumStreams API'],
    prevention: ['ADS blocking policies', 'Stream scanning', 'Host intrusion prevention'],
    recoveryPossibility: 'high'
  },
  {
    id: 'slack-space-hiding',
    name: 'Slack Space Hiding',
    category: 'data-hiding',
    platform: 'all',
    difficulty: 'medium',
    detectionDifficulty: 'hard',
    description: 'Hide data in filesystem slack space between end of file and end of cluster',
    howItWorks: 'Calculate slack space after file, write data without changing file size',
    detectionMethods: ['Slack space carving', 'Cluster analysis', 'Disk imaging'],
    prevention: ['Full disk encryption', 'Slack space monitoring', 'Integrity checking'],
    recoveryPossibility: 'high'
  },
  {
    id: 'extended-attributes',
    name: 'Extended Attributes Hiding',
    category: 'data-hiding',
    platform: 'linux',
    difficulty: 'medium',
    detectionDifficulty: 'hard',
    description: 'Store hidden data in filesystem extended attributes',
    howItWorks: 'Use setfattr/getfattr to store data in xattrs not shown by ls',
    detectionMethods: ['xattr listing', 'getfattr -d', 'Forensic tools with xattr support'],
    prevention: ['Xattr monitoring', 'Extended attribute auditing', 'File integrity checks'],
    recoveryPossibility: 'high'
  },
  {
    id: 'ntfs-volume-shadow-copy',
    name: 'Volume Shadow Copy Deletion',
    category: 'artifact-removal',
    platform: 'windows',
    difficulty: 'hard',
    detectionDifficulty: 'hard',
    description: 'Delete Volume Shadow Copies containing evidence',
    howItWorks: 'Use vssadmin or WMIC to delete shadow copies',
    detectionMethods: ['VSS audit logging', 'Shadow copy count monitoring', 'Backup system alerts'],
    prevention: ['VSS access control', 'Shadow copy backup to remote', 'Immutable storage'],
    recoveryPossibility: 'impossible'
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
          service: 'SECURITI Anti-Forensics Kit',
          version: '1.0.0',
          port: PORT,
          totalTechniques: techniques.length,
          categories: ['log-cleaning', 'timestamp-manipulation', 'artifact-removal', 'data-hiding', 'steganography']
        }, { headers: corsHeaders });
      }
      
      // List all techniques
      if (path === '/api/techniques') {
        const cat = url.searchParams.get('category');
        const plat = url.searchParams.get('platform');
        
        let filtered = [...techniques];
        if (cat) filtered = filtered.filter(t => t.category === cat);
        if (plat) filtered = filtered.filter(t => t.platform === plat || t.platform === 'all');
        
        return Response.json({ total: filtered.length, techniques: filtered }, { headers: corsHeaders });
      }
      
      // Get technique details
      if (path.startsWith('/api/techniques/') && req.method === 'GET') {
        const id = path.split('/')[3];
        const tech = techniques.find(t => t.id === id);
        if (!tech) return Response.json({ error: 'Technique not found' }, { status: 404, headers: corsHeaders });
        return Response.json(tech, { headers: corsHeaders });
      }
      
      // Simulate anti-forensics operation
      if (path === '/api/simulate' && req.method === 'POST') {
        const body = await req.json();
        const { techniqueId, target } = body;
        
        const tech = techniques.find(t => t.id === techniqueId);
        
        return Response.json({
          success: true,
          simulationId: `SIM-${Date.now()}`,
          technique: tech?.name || 'Unknown',
          target: target || 'simulated-target',
          simulatedAt: new Date().toISOString(),
          result: {
            artifactsAffected: Math.floor(Math.random() * 20) + 5,
            detectionChance: tech?.detectionDifficulty === 'easy' ? 80 :
                           tech?.detectionDifficulty === 'medium' ? 50 :
                           tech?.detectionDifficulty === 'hard' ? 20 : 5,
            recoveryPossible: tech?.recoveryPossibility || 'unknown',
            timeToExecute: `${Math.floor(Math.random() * 30) + 1} seconds`,
            toolsRequired: getToolsForTechnique(techniqueId)
          },
          warning: 'SIMULATION ONLY - No actual changes made'
        }, { headers: corsHeaders });
      }
      
      // Generate forensic checklist
      if (path === '/api/checklist' && req.method === 'POST') {
        const body = await req.json();
        const { platform, scope } = body;
        
        const checkItems = techniques
          .filter(t => t.platform === platform || t.platform === 'all')
          .map(t => ({
            technique: t.name,
            category: t.category,
            checked: false,
            status: 'not_checked',
            indicators: t.detectionMethods.slice(0, 2)
          }));
        
        return Response.json({
          platform: platform || 'windows',
          scope: scope || 'full',
          totalChecks: checkItems.length,
          items: checkItems,
          recommendation: 'Run all checks systematically'
        }, { headers: corsHeaders });
      }
      
      // Get categories
      if (path === '/api/categories') {
        return Response.json({
          categories: [...new Set(techniques.map(t => t.category))]
        }, { headers: corsHeaders });
      }
      
      return Response.json({
        error: 'Not Found',
        endpoints: ['GET /health', 'GET /api/techniques', 'GET /api/techniques/:id', 
                   'POST /api/simulate', 'POST /api/checklist', 'GET /api/categories']
      }, { status: 404, headers: corsHeaders });
      
    } catch (error: any) {
      return Response.json({ error: error.message }, { status: 500, headers: corsHeaders });
    }
  }
});

function getToolsForTechnique(id: string): string[] {
  const toolMap: Record<string, string[]> = {
    'windows-event-log-clear': ['wevtutil', 'PowerShell', 'PsExec'],
    'linux-log-clean': ['rm', 'shred', 'wipe', 'srm'],
    'selective-log-edit': ['grep', 'sed', 'vim', 'custom scripts'],
    'file-timestamp-forgery': ['timestomp', 'Set-MacTime', 'Set-MpEFlags'],
    'system-time-change': ['date', 'timedatectl', 'w32tm'],
    'timestomp-linux': ['touch', 'debugfs', 'stat'],
    'registry-artifact-removal': ['regedit', 'reg', 'PowerShell'],
    'prefetch-deletion': ['del', 'cipher', 'sdelete'],
    'shell-history-clean': ['history -c', 'unset HISTFILE', 'shred'],
    'recent-docs-clean': ['regedit', 'PowerShell'],
    'alternate-data-streams': ['cmd', 'streams.exe', 'ADS tools'],
    'slack-space-hiding': ['slacker', 'bmap', 'custom tools'],
    'extended-attributes': ['getfattr', 'setfattr', 'attr'],
    'ntfs-volume-shadow-copy': ['vssadmin', 'WMIC', 'diskshadow']
  };
  return toolMap[id] || ['Unknown tools'];
}

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🔒 SECURITI ANTI-FORENSICS KIT                             ║
║   ─────────────────────────────                               ║
║   Log Cleaning & Track Covering Simulation                   ║
║                                                               ║
║   Features:                                                   ║
║   • ${techniques.length} Anti-Forensics Techniques                       ║
║   • Multiple Categories                                       ║
║   • Detection Difficulty Scoring                              ║
║   • Recovery Possibility Analysis                              ║
║   • Simulation Engine                                         ║
║                                                               ║
║   Port: ${PORT}                                                  ║
║   Status: Running ✅                                           ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);

console.log(`[Anti-Forensics Kit] Started on http://localhost:${PORT}`);
