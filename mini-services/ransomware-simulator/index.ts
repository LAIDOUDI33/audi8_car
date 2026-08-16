/**
 * SECURITI Ransomware Simulator
 * Port: 3139
 * Purpose: Simulate ransomware attack patterns for incident response and backup testing
 */

const PORT = 3139;

interface RansomwareVariant {
  id: string;
  name: string;
  family: string;
  year: number;
  encryptionType: 'AES' | 'RSA' | 'Hybrid' | 'Custom';
  targetExtensions: string[];
  ransomNoteName: string;
  behavior: string[];
  detectionSignatures: string[];
  decryptionPossible: boolean | 'partial';
}

const variants: RansomwareVariant[] = [
  {
    id: 'wannacry',
    name: 'WannaCry',
    family: 'CryptoLocker Clone',
    year: 2017,
    encryptionType: 'Hybrid',
    targetExtensions: ['.docx', '.xlsx', '.pdf', '.jpg', '.zip', '.pptx'],
    ransomNoteName: '@Please_Read_Me@.txt',
    behavior: ['EternalBlue exploit for spread', 'Worm-like propagation', 'Bitcoin payment demand'],
    detectionSignatures: ['ETERNALBLUE signature', 'Tor C2 communication', 'Encryption of multiple files rapidly'],
    decryptionPossible: true // Microsoft released patches, some keys recovered
  },
  {
    id: 'petya-notpetya',
    name: 'NotPetya / Petya Variant',
    family: 'Petya',
    year: 2016,
    encryptionType: 'Custom',
    targetExtensions: ['MBR (Master Boot Record)'],
    ransomNoteName: 'README.TXT (displayed on boot)',
    behavior: ['Encrypts MBR', 'Prevents system boot', 'Mimikatz credential theft', 'Lateral movement via PSExec'],
    detectionSignatures: ['MBR modification', 'Credential dumping', 'SMB exploitation'],
    decryptionPossible: false
  },
  {
    id: 'locky',
    name: 'Locky',
    family: 'Locky',
    year: 2016,
    encryptionType: 'RSA+AES',
    targetExtensions: ['.js', '.vbs', '.pdf', '.doc', '.xls'],
    ransomNoteName: '_Locky_recover_instructions.txt',
    behavior: ['Macro-based delivery', 'Email attachment', 'Downloads key from C2'],
    detectionSignatures: ['Macro with download capability', 'File extension changes', 'Ransom note creation'],
    decryptionPossible: false
  },
  {
    id: 'cerber',
    name: 'Cerber',
    family: 'Cerber',
    year: 2015,
    encryptionType: 'RSA-2048 + AES',
    targetExtensions: ['.3gp', '.7z', '.avi', '.csv', '.db', '.doc', '.pdf'],
    ransomNoteName: '# DECRYPT MY FILES #.html',
    behavior: ['RaaS (Ransomware as a Service)', 'Voice ransom note (.mp3)', 'Anti-analysis techniques'],
    detectionSignatures: ['Audio file ransom note', 'RaaS infrastructure', 'Anti-debugging'],
    decryptionPossible: false
  },
  {
    id: 'ryuk',
    name: 'Ryuk',
    family: 'TrickBot-Delivered',
    year: 2018,
    encryptionType: 'AES-256',
    targetExtensions: ['.doc', '.xls', '.pdf', '.zip', '.sql', '.bak'],
    ransomNoteName: 'RyukReadMe.txt',
    behavior: ['Targeted attacks on enterprises', 'Manual lateral movement', 'High ransom demands ($millions)'],
    detectionSignatures: ['TrickBot precursor', 'Manual spreading pattern', 'Service shutdown commands'],
    decryptionPossible: false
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
          service: 'SECURITI Ransomware Simulator',
          version: '1.0.0',
          port: PORT,
          totalVariants: variants.length,
          disclaimer: 'SIMULATION ONLY - No actual encryption performed'
        }, { headers: corsHeaders });
      }
      
      // List all ransomware variants
      if (path === '/api/variants') {
        return Response.json({
          total: variants.length,
          variants: variants.map(v => ({
            id: v.id,
            name: v.name,
            family: v.family,
            year: v.year,
            encryptionType: v.encryptionType,
            decryptionPossible: v.decryptionPossible
          }))
        }, { headers: corsHeaders });
      }
      
      // Get variant details
      if (path.startsWith('/api/variants/') && req.method === 'GET') {
        const id = path.split('/')[3];
        const variant = variants.find(v => v.id === id);
        if (!variant) return Response.json({ error: 'Variant not found' }, { status: 404, headers: corsHeaders });
        return Response.json(variant, { headers: corsHeaders });
      }
      
      // Simulate ransomware attack (SAFE)
      if (path === '/api/simulate' && req.method === 'POST') {
        const body = await req.json();
        const { variantId, targetPath, simulateEncryption } = body;
        
        const variant = variants.find(v => v.id === variantId);
        
        // Simulated "encryption" results
        const filesAffected = Math.floor(Math.random() * 500) + 100;
        const encryptedSize = Math.floor(Math.random() * 10000000) + 1000000; // bytes
        
        return Response.json({
          success: true,
          simulationId: `SIM-${Date.now()}`,
          variant: variant?.name || 'Unknown',
          simulatedAt: new Date().toISOString(),
          safeMode: true,
          results: {
            filesProcessed: filesAffected,
            filesEncrypted: Math.floor(filesAffected * 0.95),
            filesSkipped: Math.floor(filesAffected * 0.05),
            dataEncrypted: `${(encryptedSize / 1048576).toFixed(2)} MB`,
            encryptionTime: `${Math.floor(Math.random() * 120) + 10} minutes (simulated)`,
            ransomNoteCreated: variant?.ransomNoteName || 'ransomnote.txt',
            wallpaperChanged: Math.random() > 0.5,
            networkActivity: {
              c2Contacted: Math.random() > 0.3,
              bitcoinWalletGenerated: true,
              exfiltratedData: Math.random() > 0.4 ? 'credentials.txt' : null
            }
          },
          impactAssessment: {
            availabilityImpact: 'CRITICAL - Files inaccessible',
            integrityImpact: 'HIGH - Data modified/encrypted',
            confidentialityImpact: 'MEDIUM - Possible data exfiltration',
            recoveryTimeWithoutBackup: 'Weeks to never',
            recoveryTimeWithBackup: 'Hours to days',
            estimatedLoss: `$${(Math.floor(Math.random() * 900000) + 100000).toLocaleString()}`
          },
          recommendations: [
            'Verify backup integrity immediately',
            'Isolate affected systems',
            'Check for lateral movement indicators',
            'Review email gateway logs for initial infection vector',
            'Consider paying only if critical data at stake AND backups truly unavailable'
          ],
          note: 'This was a SIMULATION - no files were actually encrypted'
        }, { headers: corsHeaders });
      }
      
      // Test backup effectiveness
      if (path === '/api/test/backup' && req.method === 'POST') {
        const body = await req.json();
        const { backupType, retentionDays, testRestore } = body;
        
        const backupScores: Record<string, any> = {
          'cloud': { rpo: 'hours', rto: 'hours', reliability: 95 },
          'tape': { rpo: '24h', rto: 'days', reliability: 70 },
          'nas': { rpo: 'minutes', rto: 'hours', reliability: 85 },
          'offline': { rpo: 'days', rto: 'weeks', reliability: 60 }
        };
        
        const score = backupScores[backupType] || backupScores['cloud'];
        
        return Response.json({
          success: true,
          backupTest: {
            type: backupType || 'unknown',
            score,
            effectiveAgainst: score.reliability > 80 ? 'Most ransomware' :
                              score.reliability > 60 ? 'Some variants (with caveats)' :
                              'Limited protection',
            vulnerabilities: [
              ...(score.rpo !== 'minutes' ? ['RPO too large - significant data loss possible'] : []),
              ...(retentionDays < 30 ? ['Retention too short - may not have clean version'] : []),
              ...(!testRestore ? ['No restore testing - backup may be corrupt'] : [])
            ]
          },
          recommendations: [
            'Implement 3-2-1 backup strategy (3 copies, 2 media types, 1 offsite)',
            'Test restores monthly minimum',
            'Use immutable/wORM storage for critical backups',
            'Air-gap offline backups completely'
          ]
        }, { headers: corsHeaders });
      }
      
      // Generate ransom note preview
      if (path === '/api/ransomenote/generate' && req.method === 'POST') {
        const body = await req.json();
        const { variantStyle, amount, currency, deadline } = body;
        
        const notes: Record<string, string> = {
          wannacry: `YOUR FILES ARE ENCRYPTED!

All your important files (photos, documents, databases, etc.) 
have been encrypted with strong cryptography.

To decrypt your files:
1. Send ${amount || 300} ${currency || 'USD'} worth of Bitcoin to:
   ${generateFakeBTCAddress()}

2. Send payment confirmation to:
   ${generateFakeEmail()}

3. You will receive decryption tool within 24 hours

Time remaining: ${deadline || '72 hours'}

DO NOT TRY TO DECRYPT YOURSELF - DATA WILL BE DESTROYED!`,

          generic: `NOTICE!

Your computer has been locked due to security violations.

To unlock your computer and recover your files:
- Pay: $${amount || 500}
- Contact: ${generateFakeEmail()}
- Deadline: ${deadline || '48 hours'}

Warning: Failure to comply will result in permanent data loss.`,
          
          professional: `CONFIDENTIALIAL NOTICE

${new Date().toLocaleDateString()} 

Dear System Administrator,

Your organization's data has been secured using military-grade encryption.

Encrypted assets:
- Database servers (${Math.floor(Math.random()*50)+10} tables)
- File shares (${Math.floor(Math.random()*500)+100} GB)
- Email archives (${Math.floor(Math.random()*20)+5} user accounts)

Recovery options:
1. Standard recovery: ${amount || 50} ${currency || 'BTC'}
2. Expedited recovery (+${amount || 25}): ${amount || 75} ${currency || 'BTC'}
3. Enterprise support: Contact us directly

Secure contact portal: ${generateFakeOnionAddress()}

This is a SIMULATED ransom note for training purposes.`
        };
        
        return Response.json({
          style: variantStyle || 'generic',
          note: notes[variantStyle] || notes.generic,
          warning: 'EDUCATIONAL PURPOSE ONLY - This is not a real ransom note'
        }, { headers: corsHeaders });
      }

      return Response.json({
        error: 'Not Found',
        endpoints: ['GET /health', 'GET /api/variants', 'GET /api/variants/:id',
                   'POST /api/simulate', 'POST /api/test/backup', 'POST /api/ransomenote/generate']
      }, { status: 404, headers: corsHeaders });
      
    } catch (error: any) {
      return Response.json({ error: error.message }, { status: 500, headers: corsHeaders });
    }
  }
});

function generateFakeBTCAddress(): string {
  const chars = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let addr = '';
  for (let i = 0; i < 34; i++) addr += chars[Math.floor(Math.random() * chars.length)];
  return addr;
}

function generateFakeEmail(): string {
  const domains = ['protonmail.com', 'tutanota.com', 'cock.li', 'sigaint.org'];
  const prefix = Math.random().toString(36).substring(2, 12);
  return `${prefix}@${domains[Math.floor(Math.random() * domains.length)]}`;
}

function generateFakeOnionAddress(): string {
  let addr = '';
  for (let i = 0; i < 16; i++) addr += Math.random().toString(36)[2];
  return `${addr}.onion`;
}

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   💀 SECURITI RANSOMWARE SIMULATOR                           ║
║   ─────────────────────────────                               ║
║   Encryption Attack Simulation                               ║
║                                                               ║
║   Features:                                                   ║
║   • ${variants.length} Ransomware Variants                             ║
║   • Realistic Behavior Simulation                              ║
║   • Backup Testing Framework                                  ║
║   • Ransom Note Generator                                     ║
║   • Impact Assessment                                         ║
║                                                               ║
║   ⚠️  SIMULATION ONLY - No Actual Encryption                   ║
║                                                               ║
║   Port: ${PORT}                                                  ║
║   Status: Running ✅                                           ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);

console.log(`[Ransomware Simulator] Started on http://localhost:${PORT}`);
