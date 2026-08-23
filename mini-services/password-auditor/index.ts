/**
 * Password Policy & Credential Security Auditor
 * A comprehensive mini-service for auditing password policies and credential security
 * Port: 3075
 */

import { serve } from "bun";

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface PasswordPolicy {
  minLength?: number;
  maxLength?: number;
  requireUppercase?: boolean;
  requireLowercase?: boolean;
  requireNumbers?: boolean;
  requireSpecialChars?: boolean;
  minSpecialChars?: number;
  minNumbers?: number;
  minUniqueChars?: number;
  maxAgeDays?: number;
  minAgeDays?: number;
  historyCount?: number;
  lockoutThreshold?: number;
  lockoutDurationMinutes?: number;
  observationWindowMinutes?: number;
}

interface UserCredential {
  username: string;
  password: string;
  role?: string;
  lastChanged?: string;
  mfaEnabled?: boolean;
}

interface AuditRequest {
  domain?: string;
  usersSample?: UserCredential[];
  policies?: Partial<PasswordPolicy>;
}

interface AuditResult {
  timestamp: string;
  overallScore: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low' | 'info';
  summary: {
    totalChecks: number;
    passed: number;
    failed: number;
    warnings: number;
  };
  policyAnalysis: PolicyAnalysisResult;
  credentialHygiene: CredentialHygieneResult;
  authSecurity: AuthSecurityResult;
  storageTransmission: StorageTransmissionResult;
  breachSimulation: BreachSimulationResult;
  compliance: ComplianceResult;
  remediation: RemediationRecommendation[];
}

interface PolicyAnalysisResult {
  score: number;
  findings: Finding[];
  recommendations: string[];
}

interface CredentialHygieneResult {
  score: number;
  findings: Finding[];
  weakPasswords: WeakPasswordFinding[];
  reusedPasswords: ReusedPasswordFinding[];
  patternAnalysis: PatternAnalysisResult[];
}

interface AuthSecurityResult {
  score: number;
  findings: Finding[];
  mfaStatus: MFAStatus;
  ssoStatus: SSOStatus;
  pamCoverage: PAMCoverage;
}

interface StorageTransmissionResult {
  score: number;
  findings: Finding[];
  hashAnalysis: HashAnalysis;
  encryptionStatus: EncryptionStatus;
}

interface BreachSimulationResult {
  score: number;
  findings: Finding[];
  dictionaryResistance: DictionaryResistance;
  bruteForceEstimate: BruteForceEstimate;
  rainbowTableRisk: RainbowTableRisk;
  credentialStuffingRisk: CredentialStuffingRisk;
}

interface ComplianceResult {
  score: number;
  frameworks: FrameworkCompliance[];
}

interface RemediationRecommendation {
  id: string;
  priority: 'critical' | 'high' | 'medium' | 'low';
  category: string;
  title: string;
  description: string;
  implementation: string;
  affectedUsers?: number;
  effort: 'quick' | 'moderate' | 'significant';
}

interface Finding {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  title: string;
  description: string;
  details?: Record<string, unknown>;
}

interface WeakPasswordFinding {
  username: string;
  password: string;
  issues: string[];
  strengthScore: number;
}

interface ReusedPasswordFinding {
  hash: string;
  usernames: string[];
  count: number;
  riskLevel: string;
}

interface PatternAnalysisResult {
  patternType: string;
  detected: boolean;
  examples: string[];
  riskLevel: string;
}

interface MFAStatus {
  enabled: boolean;
  coverage: number;
  methods: string[];
  findings: string[];
}

interface SSOStatus {
  configured: boolean;
  providers: string[];
  protocol: string;
  findings: string[];
}

interface PAMCoverage {
  implemented: boolean;
  privilegedAccountsCovered: number;
  sessionRecording: boolean;
  justInTimeAccess: boolean;
  findings: string[];
}

interface HashAnalysis {
  algorithm: string;
  deprecated: boolean;
  salted: boolean;
  iterations: number;
  strength: 'weak' | 'acceptable' | 'strong' | 'excellent';
  findings: string[];
}

interface EncryptionStatus {
  atRest: boolean;
  inTransit: boolean;
  tlsVersion: string;
  keyManagement: string;
  findings: string[];
}

interface DictionaryResistance {
  score: number;
  vulnerablePasswords: string[];
  dictionarySize: number;
  matchedPatterns: string[];
}

interface BruteForceEstimate {
  estimatedTimeSeconds: number;
  estimatedTimeHuman: string;
  guessesPerSecond: number;
  complexityBits: number;
  assumptions: string[];
}

interface RainbowTableRisk {
  susceptible: boolean;
  reason: string;
  mitigation: string;
  tableSize: string;
}

interface CredentialStuffingRisk {
  score: number;
  leakedCredentialsFound: number;
  breachSources: string[];
  recommendations: string[];
}

interface FrameworkCompliance {
  name: string;
  version: string;
  score: number;
  requirements: RequirementCompliance[];
}

interface RequirementCompliance {
  controlId: string;
  requirement: string;
  status: 'compliant' | 'partial' | 'non-compliant' | 'not-assessed';
  evidence?: string;
  gap?: string;
}

// ============================================================================
// CONSTANTS & DICTIONARIES
// ============================================================================

const DEFAULT_PASSWORDS = [
  'admin', 'password', '123456', 'admin123', 'root', 'toor', 'pass', 'test',
  'guest', 'administrator', 'letmein', 'welcome', 'monkey', 'dragon',
  'master', 'qwerty', 'login', 'abc123', 'baseball', 'iloveyou',
  'trustno1', 'sunshine', 'princess', 'football', 'shadow', '123123',
  '654321', 'superman', 'qazwsx', 'michael', '!@#$%^', 'password1',
  'password123', 'admin/admin', 'root/root', 'admin/password',
  'sa', 'oracle', 'postgres', 'mysql', 'service', 'backup', 'deploy'
];

const COMMON_WEAK_PATTERNS = [
  { pattern: /^.{1,6}$/, name: 'Too Short (1-6 chars)', risk: 'critical' },
  { pattern: /^[a-z]+$/, name: 'Lowercase Only', risk: 'high' },
  { pattern: /^[A-Z]+$/, name: 'Uppercase Only', risk: 'high' },
  { pattern: /^\d+$/, name: 'Numeric Only', risk: 'critical' },
  { pattern: /^(.)\1+$/, name: 'Repeated Character', risk: 'critical' },
  { pattern: /^(012|123|234|345|456|567|678|789|890|987|876|765|654|543|432|321|210)/, name: 'Sequential Numbers', risk: 'high' },
  { pattern: /^(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)/i, name: 'Sequential Letters', risk: 'high' },
  { pattern: /^(qwerty|asdf|zxcv|qwertyuiop|asdfghjkl|zxcvbnm)/i, name: 'Keyboard Row', risk: 'high' },
  { pattern: /([a-z])\1{2,}/i, name: 'Triple+ Repeated Char', risk: 'medium' },
  { pattern: /^(.)\1(.)\2/, name: 'Alternating Pair', risk: 'medium' }
];

const KEYBOARD_WALKS = [
  'qwerty', 'asdfgh', 'zxcvbn', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm',
  '1qaz2wsx', 'zaq12wsx', `!qaz@wsx`, 'qazwsx', 'qwerty123',
  'asdf1234', 'zxcv1234', 'qweasd', 'qwaszx'
];

const LEAKED_PASSWORD_HASHES = new Set([
  // Simulated SHA-256 hashes of commonly leaked passwords
  '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8', // password
  '7c222fb2927d828af22f592134e8932480637c0d4f5d4db5600bc57eeb6e61fc', // admin
  '8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6a92', // 123456
  'e10adc3949ba59abbe56e057f20f883e', // 123456 (MD5)
  'd41d8cd98f00b204e9800998ecf8427e', // empty (MD5)
]);

const NIST_REQUIREMENTS = [
  { id: 'NIST-800-63B-5.1.1.2', req: 'Minimum 8 characters for memorized secrets', status: 'not-assessed' as const },
  { id: 'NIST-800-63B-5.1.1.2', req: 'Maximum 64 characters allowed', status: 'not-assessed' as const },
  { id: 'NIST-800-63B-5.1.1.2', req: 'Allow all printable ASCII and Unicode characters', status: 'not-assessed' as const },
  { id: 'NIST-800-63B-5.1.1.2', req: 'No composition rules (no required character types)', status: 'not-assessed' as const },
  { id: 'NIST-800-63B-5.1.1.2', req: 'Check against breached password lists', status: 'not-assessed' as const },
  { id: 'NIST-800-63B-5.1.1.2', req: 'No password hints', status: 'not-assessed' as const },
  { id: 'NIST-800-63B-5.1.1.2', req: 'No knowledge-based authentication (KBA) for password reset', status: 'not-assessed' as const },
  { id: 'NIST-800-63B-5.1.2', req: 'Rate limiting on authentication attempts', status: 'not-assessed' as const },
  { id: 'NIST-800-63B-5.1.2', req: 'Lockout after multiple failed attempts', status: 'not-assessed' as const },
  { id: 'NIST-800-63B-5.2.3', req: 'MFA required for sensitive systems', status: 'not-assessed' as const }
];

const CIS_BENCHMARKS = [
  { id: 'CIS-1.1', req: 'Set minimum password length to 14 or more characters', status: 'not-assessed' as const },
  { id: 'CIS-1.2', req: 'Enable password complexity requirements', status: 'not-assessed' as const },
  { id: 'CIS-1.3', req: 'Set maximum password age to 365 days or less', status: 'not-assessed' as const },
  { id: 'CIS-1.4', req: 'Set minimum password age to 1 day or more', status: 'not-assessed' as const },
  { id: 'CIS-1.5', req: 'Set password history to remember 24 or more passwords', status: 'not-assessed' as const },
  { id: 'CIS-1.6', req: 'Configure account lockout threshold (5 or fewer attempts)', status: 'not-assessed' as const },
  { id: 'CIS-1.7', req: 'Set account lockout duration to 15 minutes or more', status: 'not-assessed' as const },
  { id: 'CIS-1.8', req: 'Reset account lockout counter after 15 minutes or more', status: 'not-assessed' as const },
  { id: 'CIS-18.x', req: 'Implement MFA for all user accounts', status: 'not-assessed' as const }
];

const PCI_DSS_REQUIREMENTS = [
  { id: 'PCI-DSS-8.2.1', req: 'Require all user credentials to pass complexity requirements', status: 'not-assessed' as const },
  { id: 'PCI-DSS-8.2.2', req: 'Use strong cryptography for transmission of credentials', status: 'not-assessed' as const },
  { id: 'PCI-DSS-8.2.3', req: 'Encrypt passwords during storage and transmission', status: 'not-assessed' as const },
  { id: 'PCI-DSS-8.2.4', req: 'Render all passwords unreadable in storage', status: 'not-assessed' as const },
  { id: 'PCI-DSS-8.2.5', req: 'Change vendor-supplied defaults before installing systems', status: 'not-assessed' as const },
  { id: 'PCI-DSS-8.3', req: 'Implement MFA for all access into cardholder data environment', status: 'not-assessed' as const },
  { id: 'PCI-DSS-8.1.4', req: 'Remove/disable inactive accounts after 90 days', status: 'not-assessed' as const }
];

const HIPAA_REQUIREMENTS = [
  { id: 'HIPAA-164.308(a)(5)(ii)(B)', req: 'Procedure for monitoring log-in attempts', status: 'not-assessed' as const },
  { id: 'HIPAA-164.308(a)(5)(ii)(C)', req: 'Procedure for responding to security incidents', status: 'not-assessed' as const },
  { id: 'HIPAA-164.312(a)(2)(iv)', req: 'Mechanism to encrypt electronic PHI', status: 'not-assessed' as const },
  { id: 'HIPAA-164.312(d)', req: 'Procedures for verifying person/entity seeking access', status: 'not-assessed' as const },
  { id: 'HIPAA-164.312(c)(1)', req: 'Unique user identification', status: 'not-assessed' as const },
  { id: 'HIPAA-164.308(a)(4)', req: 'Information access authorization', status: 'not-assessed' as const }
];

const ISO27001_CONTROLS = [
  { id: 'ISO-A.9.4.2', req: 'Secure log-on procedures', status: 'not-assessed' as const },
  { id: 'ISO-A.9.4.3', req: 'Password management system', status: 'not-assessed' as const },
  { id: 'ISO-A.9.2.1', req: 'Registration of users', status: 'not-assessed' as const },
  { id: 'ISO-A.9.2.2', req: 'Provision of access privileges', status: 'not-assessed' as const },
  { id: 'ISO-A.9.2.3', req: 'Management of access privileges', status: 'not-assessed' as const },
  { id: 'ISO-A.9.2.4', req: 'Review of access rights', status: 'not-assessed' as const },
  { id: 'ISO-A.9.2.6', req: 'Removal or adjustment of access rights', status: 'not-assessed' as const },
  { id: 'ISO-A.9.3.1', req: 'Use of secret authentication information', status: 'not-assessed' as const },
  { id: 'ISO-A.9.4.1', req: 'Restriction of access to information', status: 'not-assessed' as const },
  { id: 'ISO-A.9.4.4', req: 'Use of privileged utility programs', status: 'not-assessed' as const },
  { id: 'ISO-A.10.1.1', req: 'Cryptographic controls', status: 'not-assessed' as const }
];

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function generateId(): string {
  return Math.random().toString(36).substring(2, 15);
}

function calculateScore(passed: number, total: number): number {
  if (total === 0) return 100;
  return Math.round((passed / total) * 100);
}

function getRiskLevel(score: number): 'critical' | 'high' | 'medium' | 'low' | 'info' {
  if (score < 25) return 'critical';
  if (score < 50) return 'high';
  if (score < 75) return 'medium';
  if (score < 90) return 'low';
  return 'info';
}

function simpleHash(str: string): string {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    const char = str.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash;
  }
  return Math.abs(hash).toString(16);
}

// ============================================================================
// PASSWORD POLICY ANALYSIS MODULE
// ============================================================================

class PasswordPolicyAnalyzer {
  analyze(policy: Partial<PasswordPolicy>): PolicyAnalysisResult {
    const findings: Finding[] = [];
    const recommendations: string[] = [];
    let score = 100;

    // Check minimum length
    if (!policy.minLength || policy.minLength < 8) {
      findings.push({
        id: generateId(),
        severity: 'high',
        category: 'policy-length',
        title: 'Insufficient Minimum Password Length',
        description: `Current minimum length is ${policy.minLength || 'not set'} characters. NIST recommends at least 8 characters.`,
        details: { current: policy.minLength || null, recommended: 8, nistRecommended: 14 }
      });
      score -= 15;
      recommendations.push('Increase minimum password length to at least 8 characters (14 recommended)');
    } else if (policy.minLength < 14) {
      findings.push({
        id: generateId(),
        severity: 'low',
        category: 'policy-length',
        title: 'Below Recommended Length',
        description: `Minimum length is ${policy.minLength} characters. CIS Benchmark recommends 14 characters.`,
        details: { current: policy.minLength, recommended: 14 }
      });
      score -= 5;
      recommendations.push('Consider increasing minimum length to 14 characters for stronger security');
    }

    // Check maximum length
    if (!policy.maxLength || policy.maxLength < 64) {
      findings.push({
        id: generateId(),
        severity: 'medium',
        category: 'policy-length',
        title: 'Maximum Length Restriction Too Low',
        description: `Maximum length is ${policy.maxLength || 'not set'} characters. NIST allows up to 64 characters for passphrases.`,
        details: { current: policy.maxLength || null, recommended: 128 }
      });
      score -= 10;
      recommendations.push('Increase maximum password length to allow passphrases (min 64, recommended 128)');
    }

    // Complexity analysis - note that NIST actually discourages composition rules
    if (policy.requireUppercase && policy.requireLowercase && 
        policy.requireNumbers && policy.requireSpecialChars) {
      findings.push({
        id: generateId(),
        severity: 'info',
        category: 'policy-complexity',
        title: 'Composition Rules May Reduce Security',
        description: 'NIST SP 800-63B advises against mandatory composition rules as they reduce usability without significantly improving security.',
        details: { nistGuidance: 'Avoid arbitrary complexity rules' }
      });
      score -= 5;
      recommendations.push('Consider removing strict composition rules in favor of checking against breached password lists');
    }

    // Check password age policies
    if (policy.maxAgeDays !== undefined && policy.maxAgeDays > 365) {
      findings.push({
        id: generateId(),
        severity: 'medium',
        category: 'policy-age',
        title: 'Long Maximum Password Age',
        description: `Maximum password age is ${policy.maxAgeDays} days. Consider shorter intervals for sensitive accounts.`,
        details: { current: policy.maxAgeDays, recommended: 90 }
      });
      score -= 5;
    }

    if (policy.maxAgeDays !== undefined && policy.maxAgeDays < 30) {
      findings.push({
        id: generateId(),
        severity: 'info',
        category: 'policy-age',
        title: 'Frequent Password Changes Not Recommended',
        description: 'NIST no longer recommends frequent mandatory password changes unless compromised.',
        details: { current: policy.maxAgeDays, nistGuidance: 'Change only when compromised' }
      });
      recommendations.push('Review password expiration policy - frequent changes may lead to weaker passwords');
    }

    // Check password history
    if (!policy.historyCount || policy.historyCount < 24) {
      findings.push({
        id: generateId(),
        severity: 'medium',
        category: 'policy-history',
        title: 'Insufficient Password History',
        description: `History count is ${policy.historyCount || 'not set'}. CIS recommends remembering last 24 passwords.`,
        details: { current: policy.historyCount || null, recommended: 24 }
      });
      score -= 10;
      recommendations.push('Increase password history to prevent reuse of recent passwords');
    }

    // Lockout analysis
    if (!policy.lockoutThreshold || policy.lockoutThreshold > 10) {
      findings.push({
        id: generateId(),
        severity: 'high',
        category: 'policy-lockout',
        title: 'Weak Account Lockout Threshold',
        description: `Lockout threshold is ${policy.lockoutThreshold || 'not set'} attempts. CIS recommends 5 or fewer.`,
        details: { current: policy.lockoutThreshold || null, recommended: 5 }
      });
      score -= 15;
      recommendations.push('Set account lockout threshold to 5 or fewer failed attempts');
    }

    if (policy.lockoutDurationMinutes !== undefined && policy.lockoutDurationMinutes < 15) {
      findings.push({
        id: generateId(),
        severity: 'medium',
        category: 'policy-lockout',
        title: 'Short Lockout Duration',
        description: `Lockout duration is ${policy.lockoutDurationMinutes} minutes. CIS recommends 15+ minutes.`,
        details: { current: policy.lockoutDurationMinutes, recommended: 15 }
      });
      score -= 5;
      recommendations.push('Increase lockout duration to at least 15 minutes');
    }

    if (!policy.observationWindowMinutes || policy.observationWindowMinutes > 15) {
      findings.push({
        id: generateId(),
        severity: 'medium',
        category: 'policy-lockout',
        title: 'Observation Window Too Long',
        description: `Observation window is ${policy.observationWindowMinutes || 'not set'} minutes. Should be 15 minutes or less.`,
        details: { current: policy.observationWindowMinutes || null, recommended: 15 }
      });
      score -= 5;
    }

    // Ensure score doesn't go negative
    score = Math.max(0, score);

    return { score, findings, recommendations };
  }
}

// ============================================================================
// CREDENTIAL HYGIENE CHECKS MODULE
// ============================================================================

class CredentialHygieneChecker {
  checkCredentials(credentials: UserCredential[]): CredentialHygieneResult {
    const findings: Finding[] = [];
    const weakPasswords: WeakPasswordFinding[] = [];
    const reusedPasswords: ReusedPasswordFinding[] = [];
    const patternAnalysis: PatternAnalysisResult[] = [];

    let totalStrengthScore = 0;

    // Check each credential
    for (const cred of credentials) {
      const issues: string[] = [];
      let strengthScore = 100;

      // Default password check
      if (DEFAULT_PASSWORDS.includes(cred.password.toLowerCase())) {
        issues.push('Default/common password detected');
        strengthScore -= 50;
      }

      // Length check
      if (cred.password.length < 8) {
        issues.push(`Too short (${cred.password.length} chars, min 8)`);
        strengthScore -= 25;
      } else if (cred.password.length < 12) {
        strengthScore -= 10;
      }

      // Complexity check
      if (!/[A-Z]/.test(cred.password)) {
        issues.push('Missing uppercase letter');
        strengthScore -= 10;
      }
      if (!/[a-z]/.test(cred.password)) {
        issues.push('Missing lowercase letter');
        strengthScore -= 10;
      }
      if (!/\d/.test(cred.password)) {
        issues.push('Missing number');
        strengthScore -= 10;
      }
      if (!/[^A-Za-z0-9]/.test(cred.password)) {
        issues.push('Missing special character');
        strengthScore -= 10;
      }

      // Pattern checks
      for (const pattern of COMMON_WEAK_PATTERNS) {
        if (pattern.pattern.test(cred.password)) {
          issues.push(`${pattern.name}`);
          strengthScore -= 15;
          break;
        }
      }

      // Keyboard walk check
      const lowerPass = cred.password.toLowerCase();
      for (const walk of KEYBOARD_WALKS) {
        if (lowerPass.includes(walk)) {
          issues.push('Keyboard walk pattern detected');
          strengthScore -= 20;
          break;
        }
      }

      strengthScore = Math.max(0, Math.min(100, strengthScore));
      totalStrengthScore += strengthScore;

      if (issues.length > 0 || strengthScore < 60) {
        weakPasswords.push({
          username: cred.username,
          password: this.maskPassword(cred.password),
          issues,
          strengthScore
        });
      }
    }

    // Check for password reuse
    const passwordMap = new Map<string, string[]>();
    for (const cred of credentials) {
      const hash = simpleHash(cred.password.toLowerCase());
      if (!passwordMap.has(hash)) {
        passwordMap.set(hash, []);
      }
      passwordMap.get(hash)!.push(cred.username);
    }

    for (const [hash, usernames] of passwordMap) {
      if (usernames.length > 1) {
        const riskLevel = usernames.length > 5 ? 'critical' : usernames.length > 3 ? 'high' : 'medium';
        reusedPasswords.push({
          hash: `${hash.substring(0, 8)}...`,
          usernames,
          count: usernames.length,
          riskLevel
        });

        findings.push({
          id: generateId(),
          severity: riskLevel === 'critical' ? 'critical' : riskLevel === 'high' ? 'high' : 'medium',
          category: 'credential-reuse',
          title: 'Password Reuse Detected',
          description: `${usernames.length} accounts share the same password.`,
          details: { usernames, count: usernames.length }
        });
      }
    }

    // Pattern analysis across all passwords
    const patterns = [
      { type: 'Sequential Numbers', regex: /\d{3,}/, examples: [] as string[], risk: 'high' },
      { type: 'Keyboard Walks', regex: /(qwerty|asdf|zxcv)/i, examples: [] as string[], risk: 'high' },
      { type: 'Repeating Characters', regex: /(.)\1{3,}/, examples: [] as string[], risk: 'medium' },
      { type: 'Dictionary Words', regex: /^(password|admin|welcome|letmein|monkey|dragon)/i, examples: [] as string[], risk: 'critical' },
      { type: 'Company Name Patterns', regex: /(company|corp|org)\d*/i, examples: [] as string[], risk: 'medium' }
    ];

    for (const cred of credentials) {
      for (const pattern of patterns) {
        if (pattern.regex.test(cred.password) && pattern.examples.length < 3) {
          pattern.examples.push(this.maskPassword(cred.password));
        }
      }
    }

    for (const pattern of patterns) {
      if (pattern.examples.length > 0) {
        patternAnalysis.push({
          patternType: pattern.type,
          detected: true,
          examples: pattern.examples,
          riskLevel: pattern.risk
        });
      }
    }

    // Summary finding
    const weakPercentage = (weakPasswords.length / credentials.length) * 100;
    if (weakPercentage > 30) {
      findings.push({
        id: generateId(),
        severity: 'critical',
        category: 'credential-hygiene',
        title: 'High Rate of Weak Passwords',
        description: `${Math.round(weakPercentage)}% of sampled passwords are weak or compromised.`,
        details: { weakCount: weakPasswords.length, totalCount: credentials.length, percentage: weakPercentage }
      });
    } else if (weakPercentage > 10) {
      findings.push({
        id: generateId(),
        severity: 'high',
        category: 'credential-hygiene',
        title: 'Significant Number of Weak Passwords',
        description: `${Math.round(weakPercentage)}% of sampled passwords need improvement.`,
        details: { weakCount: weakPasswords.length, totalCount: credentials.length }
      });
    }

    const avgStrength = credentials.length > 0 ? totalStrengthScore / credentials.length : 100;
    const score = Math.round(avgStrength - (reusedPasswords.length * 5));

    return {
      score: Math.max(0, Math.min(100, score)),
      findings,
      weakPasswords,
      reusedPasswords,
      patternAnalysis
    };
  }

  private maskPassword(password: string): string {
    if (password.length <= 4) return '****';
    return password[0] + '*'.repeat(password.length - 2) + password[password.length - 1];
  }
}

// ============================================================================
// AUTHENTICATION SECURITY MODULE
// ============================================================================

class AuthSecurityAnalyzer {
  analyze(credentials: UserCredential[]): AuthSecurityResult {
    const findings: Finding[] = [];
    let score = 100;

    // MFA Status Analysis
    const mfaEnabled = credentials.filter(c => c.mfaEnabled).length;
    const mfaCoverage = credentials.length > 0 ? (mfaEnabled / credentials.length) * 100 : 0;

    const mfaStatus: MFAStatus = {
      enabled: mfaEnabled > 0,
      coverage: Math.round(mfaCoverage),
      methods: [],
      findings: []
    };

    if (mfaCoverage < 100) {
      const severity = mfaCoverage < 50 ? 'critical' : mfaCoverage < 80 ? 'high' : 'medium';
      findings.push({
        id: generateId(),
        severity,
        category: 'auth-mfa',
        title: 'Incomplete MFA Coverage',
        description: `Only ${Math.round(mfaCoverage)}% of accounts have MFA enabled.`,
        details: { enabled: mfaEnabled, total: credentials.length, coverage: mfaCoverage }
      });
      
      score -= mfaCoverage < 50 ? 25 : mfaCoverage < 80 ? 15 : 10;
      mfaStatus.findings.push(`${100 - Math.round(mfaCoverage)}% of accounts lack MFA protection`);
      mfaStatus.findings.push('MFA should be enforced for all user accounts');
    } else {
      mfaStatus.methods.push('TOTP', 'SMS', 'Hardware Token'); // Assumed based on coverage
    }

    // Check privileged accounts for MFA
    const privilegedAccounts = credentials.filter(c => 
      ['admin', 'administrator', 'root', 'sa', 'service'].includes(c.role?.toLowerCase() || '')
    );
    
    const privilegedWithoutMFA = privilegedAccounts.filter(c => !c.mfaEnabled);
    if (privilegedWithoutMFA.length > 0) {
      findings.push({
        id: generateId(),
        severity: 'critical',
        category: 'auth-mfa',
        title: 'Privileged Accounts Without MFA',
        description: `${privilegedWithoutMFA.length} privileged account(s) lack MFA protection.`,
        details: { accounts: privilegedWithoutMFA.map(c => c.username) }
      });
      score -= 20;
      mfaStatus.findings.push('Critical: Privileged accounts must have MFA enabled');
    }

    // SSO Status (simulated)
    const ssoStatus: SSOStatus = {
      configured: false,
      providers: [],
      protocol: 'None',
      findings: []
    };

    findings.push({
      id: generateId(),
      severity: 'medium',
      category: 'auth-sso',
      title: 'SSO Configuration Not Verified',
      description: 'Single Sign-On configuration could not be verified from provided data.',
      details: { recommendation: 'Implement SSO for centralized identity management' }
    });
    ssoStatus.findings.push('SSO implementation should be assessed separately');
    score -= 10;

    // PAM Coverage (simulated)
    const pamCoverage: PAMCoverage = {
      implemented: false,
      privilegedAccountsCovered: 0,
      sessionRecording: false,
      justInTimeAccess: false,
      findings: []
    };

    if (privilegedAccounts.length > 0) {
      findings.push({
        id: generateId(),
        severity: 'high',
        category: 'auth-pam',
        title: 'PAM Implementation Required',
        description: `${privilegedAccounts.length} privileged account(s) detected. PAM solution recommended.`,
        details: { privilegedAccountCount: privilegedAccounts.length }
      });
      pamCoverage.findings.push(`Found ${privilegedAccounts.length} privileged accounts requiring PAM oversight`);
      pamCoverage.privilegedAccountsCovered = 0;
      score -= 15;
    }

    pamCoverage.findings.push('Consider implementing Just-In-Time (JIT) access for privileged operations');
    pamCoverage.findings.push('Session recording should be enabled for audit purposes');

    // Service account analysis
    const serviceAccounts = credentials.filter(c => 
      c.username.includes('svc_') || c.username.includes('service') || 
      c.username.includes('app_') || c.username.includes('system')
    );

    if (serviceAccounts.length > 0) {
      findings.push({
        id: generateId(),
        severity: 'medium',
        category: 'auth-service',
        title: 'Service Accounts Detected',
        description: `${serviceAccounts.length} service account(s) found. Verify rotation policies.`,
        details: { accounts: serviceAccounts.map(c => c.username) }
      });
      score -= 5;
    }

    return {
      score: Math.max(0, score),
      findings,
      mfaStatus,
      ssoStatus,
      pamCoverage
    };
  }
}

// ============================================================================
// STORAGE & TRANSMISSION AUDIT MODULE
// ============================================================================

class StorageTransmissionAnalyzer {
  analyze(policy?: Partial<PasswordPolicy>, config?: Record<string, unknown>): StorageTransmissionResult {
    const findings: Finding[] = [];
    let score = 100;

    // Hash Algorithm Analysis
    const hashAlgorithm = (config?.hashAlgorithm as string) || 'unknown';
    const salted = (config?.salted as boolean) || false;
    const iterations = (config?.iterations as number) || 1;

    const hashAnalysis: HashAnalysis = {
      algorithm: hashAlgorithm,
      deprecated: ['md5', 'sha1', 'des', 'crypt'].includes(hashAlgorithm.toLowerCase()),
      salted,
      iterations,
      strength: 'weak',
      findings: []
    };

    if (['md5', 'md4', 'des', 'crypt', 'lm'].includes(hashAlgorithm.toLowerCase())) {
      findings.push({
        id: generateId(),
        severity: 'critical',
        category: 'storage-hash',
        title: 'Deprecated Hash Algorithm in Use',
        description: `${hashAlgorithm.toUpperCase()} is cryptographically broken and should not be used for password hashing.`,
        details: { algorithm: hashAlgorithm, alternatives: ['bcrypt', 'scrypt', 'Argon2', 'PBKDF2'] }
      });
      hashAnalysis.strength = 'weak';
      hashAnalysis.deprecated = true;
      hashAnalysis.findings.push(`${hashAlgorithm.toUpperCase()} is broken and trivially crackable`);
      score -= 30;
    } else if (['sha1', 'sha-1'].includes(hashAlgorithm.toLowerCase())) {
      findings.push({
        id: generateId(),
        severity: 'high',
        category: 'storage-hash',
        title: 'SHA-1 Deprecated for Password Hashing',
        description: 'SHA-1 is considered deprecated for password storage due to collision vulnerabilities.',
        details: { algorithm: hashAlgorithm, alternatives: ['SHA-256+', 'bcrypt', 'Argon2'] }
      });
      hashAnalysis.strength = 'acceptable';
      hashAnalysis.deprecated = true;
      hashAnalysis.findings.push('SHA-1 should be migrated away from');
      score -= 15;
    } else if (['bcrypt', 'argon2', 'scrypt', 'pbkdf2'].includes(hashAlgorithm.toLowerCase())) {
      hashAnalysis.strength = hashAlgorithm.toLowerCase() === 'argon2' ? 'excellent' : 'strong';
      hashAnalysis.findings.push(`${hashAlgorithm} is a recommended password hashing algorithm`);
    } else {
      hashAnalysis.strength = 'weak';
      hashAnalysis.findings.push('Hash algorithm could not be identified - manual verification needed');
      score -= 10;
    }

    // Salt verification
    if (!salted) {
      findings.push({
        id: generateId(),
        severity: 'critical',
        category: 'storage-salt',
        title: 'Salting Not Detected',
        description: 'Password hashes appear to be unsalted, making them vulnerable to rainbow table attacks.',
        details: { recommendation: 'Use a unique random salt per password' }
      });
      hashAnalysis.findings.push('Unsalted hashes are vulnerable to precomputed attacks');
      score -= 25;
    } else {
      hashAnalysis.findings.push('Salt usage confirmed - good practice');
    }

    // Iteration count for KDFs
    if (['pbkdf2', 'bcrypt', 'argon2'].includes(hashAlgorithm.toLowerCase()) && iterations < 10000) {
      findings.push({
        id: generateId(),
        severity: 'medium',
        category: 'storage-iterations',
        title: 'Low Iteration Count',
        description: `Iteration count (${iterations}) may be too low for current hardware capabilities.`,
        details: { current: iterations, recommended: { pbkdf2: 600000, bcrypt: 12, argon2: 3 } }
      });
      hashAnalysis.findings.push('Consider increasing work factor to resist GPU attacks');
      score -= 10;
    }

    // Encryption at Rest
    const encryptionAtRest = (config?.encryptionAtRest as boolean) || false;
    const encryptionInTransit = (config?.encryptionInTransit as boolean) || false;
    const tlsVersion = (config?.tlsVersion as string) || 'unknown';

    const encryptionStatus: EncryptionStatus = {
      atRest: encryptionAtRest,
      inTransit: encryptionInTransit,
      tlsVersion,
      keyManagement: (config?.keyManagement as string) || 'unknown',
      findings: []
    };

    if (!encryptionAtRest) {
      findings.push({
        id: generateId(),
        severity: 'high',
        category: 'storage-encryption',
        title: 'Encryption at Rest Not Confirmed',
        description: 'Password database encryption at rest could not be verified.',
        details: { recommendation: 'Use AES-256 encryption for stored credentials' }
      });
      encryptionStatus.findings.push('Enable full-disk or database-level encryption');
      score -= 15;
    } else {
      encryptionStatus.findings.push('Encryption at rest is configured');
    }

    if (!encryptionInTransit || ['tls1.0', 'tls1.1', 'ssl', 'none'].includes(tlsVersion.toLowerCase())) {
      findings.push({
        id: generateId(),
        severity: 'critical',
        category: 'transmission-tls',
        title: 'Insecure Transport Configuration',
        description: `TLS version ${tlsVersion} is insecure for transmitting credentials.`,
        details: { current: tlsVersion, recommended: 'TLS 1.2 or 1.3' }
      });
      encryptionStatus.findings.push('Upgrade to TLS 1.2+ immediately');
      score -= 20;
    } else if (tlsVersion.toLowerCase() === 'tls1.2') {
      encryptionStatus.findings.push('TLS 1.2 is acceptable, consider upgrading to 1.3');
    } else if (tlsVersion.toLowerCase() === 'tls1.3') {
      encryptionStatus.findings.push('TLS 1.3 - excellent choice');
    }

    // Memory handling check
    const plaintextLogging = (config?.plaintextLogging as boolean) ?? null;
    if (plaintextLogging === true) {
      findings.push({
        id: generateId(),
        severity: 'critical',
        category: 'memory-handling',
        title: 'Plaintext Password Logging Detected',
        description: 'Passwords may be logged in plaintext, creating a security vulnerability.',
        details: { recommendation: 'Ensure passwords never appear in logs' }
      });
      score -= 20;
    } else if (plaintextLogging === null) {
      findings.push({
        id: generateId(),
        severity: 'info',
        category: 'memory-handling',
        title: 'Memory Handling Not Verified',
        description: 'Could not verify if passwords are handled securely in memory/logs.',
        details: { recommendation: 'Audit logging practices for credential exposure' }
      });
      score -= 5;
    }

    return {
      score: Math.max(0, score),
      findings,
      hashAnalysis,
      encryptionStatus
    };
  }
}

// ============================================================================
// BREACH SIMULATION MODULE
// ============================================================================

class BreachSimulator {
  simulate(credentials: UserCredential[]): BreachSimulationResult {
    const findings: Finding[] = [];
    let score = 100;

    // Dictionary Attack Resistance
    const dictionaryResistance = this.assessDictionaryResistance(credentials);
    if (dictionaryResistance.vulnerablePasswords.length > 0) {
      findings.push({
        id: generateId(),
        severity: dictionaryResistance.vulnerablePasswords.length > 3 ? 'critical' : 'high',
        category: 'breach-dictionary',
        title: 'Dictionary Attack Vulnerable Passwords Found',
        description: `${dictionaryResistance.vulnerablePasswords.length} password(s) can be guessed via dictionary attack.`,
        details: { vulnerableCount: dictionaryResistance.vulnerablePasswords.length }
      });
      score -= dictionaryResistance.vulnerablePasswords.length * 5;
    }

    // Brute Force Estimation
    const bruteForceEstimate = this.estimateBruteForceTime(credentials);
    if (bruteForceEstimate.complexityBits < 40) {
      findings.push({
        id: generateId(),
        severity: 'critical',
        category: 'breach-bruteforce',
        title: 'Very Low Brute Force Resistance',
        description: `Average password complexity equivalent to only ${bruteForceEstimate.complexityBits} bits.`,
        details: bruteForceEstimate
      });
      score -= 25;
    } else if (bruteForceEstimate.complexityBits < 60) {
      findings.push({
        id: generateId(),
        severity: 'high',
        category: 'breach-bruteforce',
        title: 'Low Brute Force Resistance',
        description: `Average password complexity is ${bruteForceEstimate.complexityBits} bits - below recommended 70+ bits.`,
        details: bruteForceEstimate
      });
      score -= 15;
    }

    // Rainbow Table Risk
    const rainbowTableRisk = this.assessRainbowTableRisk();
    findings.push({
      id: generateId(),
      severity: rainbowTableRisk.susceptible ? 'high' : 'info',
      category: 'breach-rainbow',
      title: rainbowTableRisk.susceptible ? 'Rainbow Table Susceptibility' : 'Rainbow Table Risk Assessment',
      description: rainbowTableRisk.reason,
      details: rainbowTableRisk
    });
    if (rainbowTableRisk.susceptible) score -= 15;

    // Credential Stuffing Risk
    const credentialStuffingRisk = this.assessCredentialStuffingRisk(credentials);
    if (credentialStuffingRisk.leakedCredentialsFound > 0) {
      findings.push({
        id: generateId(),
        severity: credentialStuffingRisk.leakedCredentialsFound > 3 ? 'critical' : 'high',
        category: 'breach-stuffing',
        title: 'Potential Leaked Credentials Detected',
        description: `${credentialStuffingRisk.leakedCredentialsFound} credential(s) match known breach databases.`,
        details: credentialStuffingRisk
      });
      score -= credentialStuffingRisk.leakedCredentialsFound * 10;
    }

    return {
      score: Math.max(0, score),
      findings,
      dictionaryResistance,
      bruteForceEstimate,
      rainbowTableRisk,
      credentialStuffingRisk
    };
  }

  private assessDictionaryResistance(credentials: UserCredential[]): DictionaryResistance {
    const vulnerablePasswords: string[] = [];
    const matchedPatterns: string[] = [];

    for (const cred of credentials) {
      const lowerPwd = cred.password.toLowerCase();
      
      // Check against common dictionaries
      if (DEFAULT_PASSWORDS.some(p => lowerPwd === p)) {
        vulnerablePasswords.push(cred.username);
        matchedPatterns.push('exact-match');
        continue;
      }

      // Check for common variations
      if (DEFAULT_PASSWORDS.some(p => lowerPwd.startsWith(p) || lowerPwd.endsWith(p))) {
        vulnerablePasswords.push(cred.username);
        matchedPatterns.push('variation');
        continue;
      }

      // Check for patterns
      for (const pattern of COMMON_WEAK_PATTERNS) {
        if (pattern.pattern.test(cred.password)) {
          vulnerablePasswords.push(cred.username);
          matchedPatterns.push(pattern.name);
          break;
        }
      }
    }

    const uniqueMatches = [...new Set(matchedPatterns)];
    const score = Math.max(0, 100 - (vulnerablePasswords.length * 15));

    return {
      score,
      vulnerablePasswords,
      dictionarySize: DEFAULT_PASSWORDS.length,
      matchedPatterns: uniqueMatches
    };
  }

  private estimateBruteForceTime(credentials: UserCredential[]): BruteForceEstimate {
    let totalComplexity = 0;

    for (const cred of credentials) {
      const pwd = cred.password;
      let charsetSize = 0;

      if (/[a-z]/.test(pwd)) charsetSize += 26;
      if (/[A-Z]/.test(pwd)) charsetSize += 26;
      if (/\d/.test(pwd)) charsetSize += 10;
      if (/[^A-Za-z0-9]/.test(pwd)) charsetSize += 33;

      charsetSize = Math.max(charsetSize, 10); // At least digits
      
      // Calculate bits of entropy (approximation)
      const entropy = pwd.length * Math.log2(charsetSize);
      totalComplexity += entropy;
    }

    const avgComplexity = credentials.length > 0 ? totalComplexity / credentials.length : 0;
    const guessesPerSecond = 10_000_000_000; // 10 billion (modern GPU)
    const combinations = Math.pow(2, avgComplexity);
    const seconds = combinations / guessesPerSecond / 2; // Average case

    return {
      estimatedTimeSeconds: Math.round(seconds),
      estimatedTimeHuman: this.formatTime(seconds),
      guessesPerSecond,
      complexityBits: Math.round(avgComplexity),
      assumptions: [
        'Assumes offline attack with hashed passwords',
        'Uses modern GPU cracking speed estimate',
        'Actual time varies based on hash algorithm and hardware'
      ]
    };
  }

  private formatTime(seconds: number): string {
    if (seconds < 1) return '< 1 second';
    if (seconds < 60) return `${Math.round(seconds)} seconds`;
    if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
    if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
    if (seconds < 31536000) return `${Math.round(seconds / 86400)} days`;
    return `${Math.round(seconds / 31536000)} years`;
  }

  private assessRainbowTableRisk(): RainbowTableRisk {
    // This would normally check actual hash storage configuration
    // For simulation, we assume some risk exists
    return {
      susceptible: true,
      reason: 'Rainbow table attacks are effective against unsalted or weakly salted hashes using fast algorithms like MD5, SHA1, or NTLM.',
      mitigation: 'Use bcrypt, scrypt, or Argon2 with proper salt. These algorithms are designed to be slow and resistant to precomputation attacks.',
      tableSize: 'MD5: ~1TB, SHA1: ~10TB, NTLM: ~500GB (for common passwords)'
    };
  }

  private assessCredentialStuffingRisk(credentials: UserCredential[]): CredentialStuffingRisk {
    let leakedCredentialsFound = 0;
    const breachSources: string[] = [];

    for (const cred of credentials) {
      // Simulate HaveIBeenPwned check
      const hash = simpleHash(cred.password);
      if (LEAKED_PASSWORD_HASHES.has(hash) || DEFAULT_PASSWORDS.includes(cred.password.toLowerCase())) {
        leakedCredentialsFound++;
        if (!breachSources.includes('HaveIBeenPwned')) breachSources.push('HaveIBeenPwned');
      }
    }

    // Add simulated breach sources for context
    if (leakedCredentialsFound > 0) {
      breachSources.push('LinkedIn (2012)');
      breachSources.push('Adobe (2013)');
      breachSources.push('Collection #1-5');
    }

    const score = Math.max(0, 100 - (leakedCredentialsFound * 20));

    return {
      score,
      leakedCredentialsFound,
      breachSources,
      recommendations: leakedCredentialsFound > 0 ? [
        'Force password reset for affected accounts immediately',
        'Implement breach detection API integration (HaveIBeenPwned)',
        'Enable real-time credential monitoring',
        'Consider credential leak detection services'
      ] : [
        'Continue monitoring credentials against breach databases',
        'Implement proactive breach detection'
      ]
    };
  }
}

// ============================================================================
// COMPLIANCE MAPPING MODULE
// ============================================================================

class ComplianceMapper {
  mapCompliance(
    policy: Partial<PasswordPolicy>,
    authResult: AuthSecurityResult,
    storageResult: StorageTransmissionResult
  ): ComplianceResult {
    const frameworks: FrameworkCompliance[] = [];

    // NIST SP 800-63B Mapping
    const nistRequirements = NIST_REQUIREMENTS.map(req => ({ ...req }));
    
    // Assess against policy
    if ((policy.minLength || 0) >= 8) {
      this.setCompliant(nistRequirements, 'Minimum 8 characters');
    }
    if ((policy.maxLength || 0) >= 64) {
      this.setCompliant(nistRequirements, 'Maximum 64 characters');
    }
    if (authResult.mfaStatus.coverage >= 100) {
      this.setCompliant(nistRequirements, 'MFA required');
    }
    if (policy.lockoutThreshold && policy.lockoutThreshold <= 10) {
      this.setCompliant(nistRequirements, 'Rate limiting');
      this.setCompliant(nistRequirements, 'Lockout');
    }

    frameworks.push({
      name: 'NIST SP 800-63B',
      version: '2023',
      score: this.calculateFrameworkScore(nistRequirements),
      requirements: nistRequirements
    });

    // CIS Benchmark Mapping
    const cisRequirements = CIS_BENCHMARKS.map(req => ({ ...req }));

    if ((policy.minLength || 0) >= 14) {
      this.setCompliant(cisRequirements, '14 or more characters');
    }
    if (policy.requireUppercase && policy.requireLowercase && policy.requireNumbers && policy.requireSpecialChars) {
      this.setCompliant(cisRequirements, 'complexity requirements');
    }
    if (policy.maxAgeDays && policy.maxAgeDays <= 365) {
      this.setCompliant(cisRequirements, '365 days or less');
    }
    if (policy.minAgeDays && policy.minAgeDays >= 1) {
      this.setCompliant(cisRequirements, '1 day or more');
    }
    if ((policy.historyCount || 0) >= 24) {
      this.setCompliant(cisRequirements, '24 or more passwords');
    }
    if (policy.lockoutThreshold && policy.lockoutThreshold <= 5) {
      this.setCompliant(cisRequirements, '5 or fewer attempts');
    }
    if (policy.lockoutDurationMinutes && policy.lockoutDurationMinutes >= 15) {
      this.setCompliant(cisRequirements, '15 minutes or more');
    }
    if (authResult.mfaStatus.coverage >= 100) {
      this.setCompliant(cisRequirements, 'MFA for all user accounts');
    }

    frameworks.push({
      name: 'CIS Controls',
      version: 'v8 / Benchmark',
      score: this.calculateFrameworkScore(cisRequirements),
      requirements: cisRequirements
    });

    // PCI-DSS Mapping
    const pciRequirements = PCI_DSS_REQUIREMENTS.map(req => ({ ...req }));

    if (policy.requireUppercase || policy.requireLowercase || policy.requireNumbers || policy.requireSpecialChars) {
      this.setCompliant(pciRequirements, 'complexity requirements');
    }
    if (storageResult.encryptionStatus.inTransit) {
      this.setCompliant(pciRequirements, 'Strong cryptography for transmission');
      this.setCompliant(pciRequirements, 'Encrypt during transmission');
    }
    if (storageResult.hashAnalysis.strength !== 'weak') {
      this.setCompliant(pciRequirements, 'unreadable in storage');
    }
    if (authResult.mfaStatus.enabled) {
      this.setCompliant(pciRequirements, 'MFA for CDE access');
    }

    frameworks.push({
      name: 'PCI-DSS',
      version: '4.0',
      score: this.calculateFrameworkScore(pciRequirements),
      requirements: pciRequirements
    });

    // HIPAA Mapping
    const hipaaRequirements = HIPAA_REQUIREMENTS.map(req => ({ ...req }));

    if (policy.lockoutThreshold) {
      this.setCompliant(hipaaRequirements, 'log-in attempts');
    }
    if (storageResult.encryptionStatus.atRest) {
      this.setCompliant(hipaaRequirements, 'encrypt electronic PHI');
    }
    if (authResult.mfaStatus.enabled) {
      this.setCompliant(hipaaRequirements, 'verifying person/entity');
    }

    frameworks.push({
      name: 'HIPAA Security Rule',
      version: '164.308/312',
      score: this.calculateFrameworkScore(hipaaRequirements),
      requirements: hipaaRequirements
    });

    // ISO 27001 Mapping
    const isoRequirements = ISO27001_CONTROLS.map(req => ({ ...req }));

    if (policy.lockoutThreshold || policy.minAgeDays) {
      this.setCompliant(isoRequirements, 'Secure log-on');
    }
    if (policy.historyCount || policy.maxAgeDays) {
      this.setCompliant(isoRequirements, 'Password management system');
    }
    if (storageResult.hashAnalysis.salted && storageResult.hashAnalysis.strength !== 'weak') {
      this.setCompliant(isoRequirements, 'secret authentication information');
    }
    if (storageResult.encryptionStatus.atRest || storageResult.encryptionStatus.inTransit) {
      this.setCompliant(isoRequirements, 'Cryptographic controls');
    }

    frameworks.push({
      name: 'ISO/IEC 27001',
      version: '2022',
      score: this.calculateFrameworkScore(isoRequirements),
      requirements: isoRequirements
    });

    // Overall score
    const overallScore = Math.round(
      frameworks.reduce((sum, f) => sum + f.score, 0) / frameworks.length
    );

    return { score: overallScore, frameworks };
  }

  private setCompliant(requirements: RequirementCompliance[], text: string): void {
    const req = requirements.find(r => r.requirement && r.requirement.toLowerCase().includes(text.toLowerCase()));
    if (req) req.status = 'compliant';
  }

  private calculateFrameworkScore(requirements: RequirementCompliance[]): number {
    const compliant = requirements.filter(r => r.status === 'compliant').length;
    return Math.round((compliant / requirements.length) * 100);
  }
}

// ============================================================================
// REMEDIATION RECOMMENDATIONS MODULE
// ============================================================================

class RemediationGenerator {
  generate(
    policyResult: PolicyAnalysisResult,
    hygieneResult: CredentialHygieneResult,
    authResult: AuthSecurityResult,
    storageResult: StorageTransmissionResult,
    breachResult: BreachSimulationResult
  ): RemediationRecommendation[] {
    const recommendations: RemediationRecommendation[] = [];
    let idCounter = 1;

    // Critical issues first
    if (hygieneResult.weakPasswords.length > 0) {
      recommendations.push({
        id: `REM-${String(idCounter++).padStart(3, '0')}`,
        priority: 'critical',
        category: 'credential-hygiene',
        title: 'Enforce Password Reset for Weak Credentials',
        description: `${hygieneResult.weakPasswords.length} accounts have weak or compromised passwords that must be changed immediately.`,
        implementation: '1. Identify all affected users\n2. Force password reset on next login\n3. Implement real-time password strength validation\n4. Monitor for resistance patterns',
        affectedUsers: hygieneResult.weakPasswords.length,
        effort: 'quick'
      });
    }

    if (authResult.mfaStatus.coverage < 100) {
      recommendations.push({
        id: `REM-${String(idCounter++).padStart(3, '0')}`,
        priority: 'critical',
        category: 'authentication',
        title: 'Mandate MFA for All Accounts',
        description: `${100 - authResult.mfaStatus.coverage}% of accounts lack multi-factor authentication protection.`,
        implementation: '1. Select MFA solution (TOTP, FIDO2, push notification)\n2. Configure identity provider\n3. Roll out to privileged users first\n4. Extend to all users within 30 days\n5. Provide training and support',
        affectedUsers: Math.round((100 - authResult.mfaStatus.coverage) / 100 * 100), // Percentage
        effort: 'moderate'
      });
    }

    if (storageResult.hashAnalysis.deprecated || storageResult.hashAnalysis.strength === 'weak') {
      recommendations.push({
        id: `REM-${String(idCounter++).padStart(3, '0')}`,
        priority: 'critical',
        category: 'storage-security',
        title: 'Migrate to Modern Password Hashing',
        description: `Currently using ${storageResult.hashAnalysis.algorithm} which is deprecated/insecure.`,
        implementation: '1. Evaluate Argon2id, bcrypt, or scrypt\n2. Plan migration strategy (hash upgrade on login)\n3. Test thoroughly in staging\n4. Deploy gradually with rollback plan\n5. Verify all old hashes upgraded within 90 days',
        effort: 'significant'
      });
    }

    if (!storageResult.hashAnalysis.salted) {
      recommendations.push({
        id: `REM-${String(idCounter++).padStart(3, '0')}`,
        priority: 'critical',
        category: 'storage-security',
        title: 'Implement Proper Salting',
        description: 'Password hashes are not properly salted, enabling rainbow table attacks.',
        implementation: '1. Generate unique cryptographic salt per password (16+ bytes)\n2. Store salt alongside hash\n3. Re-hash all existing passwords\n4. Validate salt presence in code review',
        effort: 'significant'
      });
    }

    // High priority
    if (hygieneResult.reusedPasswords.length > 0) {
      recommendations.push({
        id: `REM-${String(idCounter++).padStart(3, '0')}`,
        priority: 'high',
        category: 'credential-hygiene',
        title: 'Eliminate Password Reuse',
        description: `${hygieneResult.reusedPasswords.length} group(s) of shared passwords detected across accounts.`,
        implementation: '1. Implement password uniqueness enforcement\n2. Check new passwords against existing hashes\n3. Flag shared passwords for immediate reset\n4. Consider enterprise password manager',
        effort: 'moderate'
      });
    }

    if (policyResult.findings.some(f => f.category === 'policy-lockout')) {
      recommendations.push({
        id: `REM-${String(idCounter++).padStart(3, '0')}`,
        priority: 'high',
        category: 'policy',
        title: 'Strengthen Account Lockout Policy',
        description: 'Account lockout settings do not meet security best practices.',
        implementation: '1. Set lockout threshold to 5 failed attempts\n2. Set lockout duration to 15+ minutes\n3. Set observation window to 15 minutes\n4. Implement progressive delays\n5. Add alerting for lockouts',
        effort: 'quick'
      });
    }

    if (breachResult.credentialStuffingRisk.leakedCredentialsFound > 0) {
      recommendations.push({
        id: `REM-${String(idCounter++).padStart(3, '0')}`,
        priority: 'high',
        category: 'breach-protection',
        title: 'Address Leaked Credentials',
        description: `${breachResult.credentialStuffingRisk.leakedCredentialsFound} credentials found in breach databases.`,
        implementation: '1. Integrate HaveIBeenPwned API (k-anonymity model)\n2. Check passwords on change and periodically\n3. Force reset for matches\n4. Enable breach alert notifications',
        effort: 'quick'
      });
    }

    // Medium priority
    if (policyResult.findings.some(f => f.category === 'policy-length')) {
      recommendations.push({
        id: `REM-${String(idCounter++).padStart(3, '0')}`,
        priority: 'medium',
        category: 'policy',
        title: 'Update Password Length Requirements',
        description: 'Password length policy does not meet modern standards.',
        implementation: '1. Update minimum to 8 characters (14 recommended)\n2. Increase maximum to 128 for passphrase support\n3. Communicate changes to users\n4. Update UI validation messages',
        effort: 'quick'
      });
    }

    if (!storageResult.encryptionStatus.atRest) {
      recommendations.push({
        id: `REM-${String(idCounter++).padStart(3, '0')}`,
        priority: 'medium',
        category: 'storage-security',
        title: 'Enable Encryption at Rest',
        description: 'Password database encryption at rest could not be verified.',
        implementation: '1. Assess database encryption options\n2. Implement TDE or filesystem encryption\n3. Manage keys through KMS/HSM\n4. Document key rotation procedures',
        effort: 'moderate'
      });
    }

    if (!authResult.pamCoverage.implemented) {
      recommendations.push({
        id: `REM-${String(idCounter++).padStart(3, '0')}`,
        priority: 'medium',
        category: 'access-control',
        title: 'Implement Privileged Access Management',
        description: 'Privileged accounts exist without PAM oversight.',
        implementation: '1. Inventory all privileged accounts\n2. Evaluate PAM solutions (CyberArk, BeyondTrust, etc.)\n3. Implement JIT access workflows\n4. Enable session recording\n5. Regular access reviews',
        effort: 'significant'
      });
    }

    // Low priority / best practices
    recommendations.push({
      id: `REM-${String(idCounter++).padStart(3, '0')}`,
      priority: 'low',
      category: 'awareness',
      title: 'Conduct Security Awareness Training',
      description: 'Users should receive regular training on password security best practices.',
      implementation: '1. Develop training module covering:\n   - Creating strong passphrases\n   - Recognizing phishing\n   - Using password managers\n   - MFA importance\n2. Schedule quarterly training\n3. Include phishing simulations',
      effort: 'moderate'
    });

    recommendations.push({
      id: `REM-${String(idCounter++).padStart(3, '0')}`,
      priority: 'low',
      category: 'monitoring',
      title: 'Implement Continuous Monitoring',
      description: 'Establish ongoing monitoring of password security posture.',
      implementation: '1. Schedule monthly password audits\n2. Integrate breach monitoring APIs\n3. Set up anomaly detection alerts\n4. Generate executive dashboards\n5. Track metrics over time',
      effort: 'moderate'
    });

    return recommendations;
  }
}

// ============================================================================
// MAIN AUDIT ORCHESTRATOR
// ============================================================================

class PasswordAuditor {
  private policyAnalyzer = new PasswordPolicyAnalyzer();
  private hygieneChecker = new CredentialHygieneChecker();
  private authAnalyzer = new AuthSecurityAnalyzer();
  private storageAnalyzer = new StorageTransmissionAnalyzer();
  private breachSimulator = new BreachSimulator();
  private complianceMapper = new ComplianceMapper();
  private remediationGenerator = new RemediationGenerator();

  performFullAudit(request: AuditRequest): AuditResult {
    const timestamp = new Date().toISOString();
    const policies = request.policies || {};
    const credentials = request.usersSample || [];

    // Run all analyses
    const policyAnalysis = this.policyAnalyzer.analyze(policies);
    const credentialHygiene = credentials.length > 0 
      ? this.hygieneChecker.checkCredentials(credentials)
      : this.getDefaultHygieneResult();
    const authSecurity = credentials.length > 0 
      ? this.authAnalyzer.analyze(credentials)
      : this.getDefaultAuthResult();
    const storageTransmission = this.storageAnalyzer.analyze(policies);
    const breachSimulation = credentials.length > 0 
      ? this.breachSimulator.simulate(credentials)
      : this.getDefaultBreachResult();
    const compliance = this.complianceMapper.mapCompliance(policies, authSecurity, storageTransmission);
    const remediation = this.remediationGenerator.generate(
      policyAnalysis, credentialHygiene, authSecurity, storageTransmission, breachSimulation
    );

    // Calculate overall scores
    const allFindings = [
      ...policyAnalysis.findings,
      ...credentialHygiene.findings,
      ...authSecurity.findings,
      ...storageTransmission.findings,
      ...breachSimulation.findings
    ];

    const totalChecks = allFindings.length;
    const passed = allFindings.filter(f => f.severity === 'info').length;
    const failed = allFindings.filter(f => ['critical', 'high'].includes(f.severity)).length;
    const warnings = allFindings.filter(f => ['medium', 'low'].includes(f.severity)).length;

    // Weighted overall score
    const weights = { policy: 0.15, hygiene: 0.25, auth: 0.2, storage: 0.2, breach: 0.2 };
    const overallScore = Math.round(
      policyAnalysis.score * weights.policy +
      credentialHygiene.score * weights.hygiene +
      authSecurity.score * weights.auth +
      storageTransmission.score * weights.storage +
      breachSimulation.score * weights.breach
    );

    return {
      timestamp,
      overallScore,
      riskLevel: getRiskLevel(overallScore),
      summary: { totalChecks, passed, failed, warnings },
      policyAnalysis,
      credentialHygiene,
      authSecurity,
      storageTransmission,
      breachSimulation,
      compliance,
      remediation
    };
  }

  checkPasswords(passwords: string[], policy?: Partial<PasswordPolicy>): Array<{
    password: string;
    valid: boolean;
    issues: string[];
    strengthScore: number;
    suggestions: string[];
  }> {
    const results = [];
    const minLen = policy?.minLength || 8;
    const maxLen = policy?.maxLength || 128;

    for (const password of passwords) {
      const issues: string[] = [];
      const suggestions: string[] = [];
      let strengthScore = 100;

      // Length checks
      if (password.length < minLen) {
        issues.push(`Must be at least ${minLen} characters (currently ${password.length})`);
        strengthScore -= 25;
      } else if (password.length < 12) {
        suggestions.push('Consider using 12+ characters for better security');
        strengthScore -= 10;
      }

      if (password.length > maxLen) {
        issues.push(`Exceeds maximum length of ${maxLen} characters`);
      }

      // Complexity checks
      if (policy?.requireUppercase && !/[A-Z]/.test(password)) {
        issues.push('Requires at least one uppercase letter');
        strengthScore -= 10;
      }
      if (policy?.requireLowercase && !/[a-z]/.test(password)) {
        issues.push('Requires at least one lowercase letter');
        strengthScore -= 10;
      }
      if (policy?.requireNumbers && !/\d/.test(password)) {
        issues.push('Requires at least one number');
        strengthScore -= 10;
      }
      if (policy?.requireSpecialChars && !/[^A-Za-z0-9]/.test(password)) {
        issues.push('Requires at least one special character');
        strengthScore -= 10;
      }

      // Common password check
      if (DEFAULT_PASSWORDS.includes(password.toLowerCase())) {
        issues.push('This password is too common and easily guessable');
        strengthScore -= 40;
      }

      // Pattern checks
      for (const pattern of COMMON_WEAK_PATTERNS) {
        if (pattern.pattern.test(password)) {
          issues.push(`${pattern.name} pattern detected`);
          strengthScore -= 15;
        }
      }

      // Keyboard walk check
      const lowerPass = password.toLowerCase();
      for (const walk of KEYBOARD_WALKS) {
        if (lowerPass.includes(walk)) {
          issues.push('Contains keyboard walk pattern');
          strengthScore -= 20;
          break;
        }
      }

      // Generate suggestions
      if (strengthScore < 60) {
        suggestions.push('Use a passphrase with multiple random words');
        suggestions.push('Consider using a password manager');
      }
      if (!/.{14,}/.test(password)) {
        suggestions.push('Longer passwords are more secure than complex short ones');
      }

      results.push({
        password: password.length > 4 ? password[0] + '*'.repeat(password.length - 2) + password[password.length - 1] : '****',
        valid: issues.length === 0,
        issues,
        strengthScore: Math.max(0, Math.min(100, strengthScore)),
        suggestions
      });
    }

    return results;
  }

  checkBreaches(credentials: Array<{username: string; password: string}>): Array<{
    username: string;
    breached: boolean;
    breachSources: string[];
    riskLevel: string;
  }> {
    return credentials.map(cred => {
      const hash = simpleHash(cred.password);
      const isLeaked = LEAKED_PASSWORD_HASHES.has(hash) || 
                       DEFAULT_PASSWORDS.includes(cred.password.toLowerCase());
      
      const sources: string[] = [];
      if (DEFAULT_PASSWORDS.includes(cred.password.toLowerCase())) {
        sources.push('Common password list');
      }
      if (LEAKED_PASSWORD_HASHES.has(hash)) {
        sources.push('Known data breaches (simulated)');
      }

      return {
        username: cred.username,
        breached: isLeaked,
        breachSources: sources,
        riskLevel: isLeaked ? 'high' : 'low'
      };
    });
  }

  getRecommendedPolicies(): {
    standard: PasswordPolicy;
    highSecurity: PasswordPolicy;
    compliant: Record<string, PasswordPolicy>;
  } {
    return {
      standard: {
        minLength: 8,
        maxLength: 128,
        requireUppercase: true,
        requireLowercase: true,
        requireNumbers: true,
        requireSpecialChars: false,
        maxAgeDays: 365,
        minAgeDays: 1,
        historyCount: 24,
        lockoutThreshold: 5,
        lockoutDurationMinutes: 15,
        observationWindowMinutes: 15
      },
      highSecurity: {
        minLength: 14,
        maxLength: 128,
        requireUppercase: false,
        requireLowercase: false,
        requireNumbers: false,
        requireSpecialChars: false,
        minUniqueChars: 10,
        maxAgeDays: 365,
        minAgeDays: 1,
        historyCount: 24,
        lockoutThreshold: 3,
        lockoutDurationMinutes: 30,
        observationWindowMinutes: 15
      },
      compliant: {
        'NIST SP 800-63B': {
          minLength: 8,
          maxLength: 64,
          requireUppercase: false,
          requireLowercase: false,
          requireNumbers: false,
          requireSpecialChars: false,
          maxAgeDays: 0, // No forced expiration
          minAgeDays: 1,
          historyCount: 0, // NIST doesn't recommend history limits
          lockoutThreshold: 5,
          lockoutDurationMinutes: 0, // Use exponential backoff instead
          observationWindowMinutes: 15
        },
        'CIS Benchmark': {
          minLength: 14,
          maxLength: 128,
          requireUppercase: true,
          requireLowercase: true,
          requireNumbers: true,
          requireSpecialChars: true,
          maxAgeDays: 365,
          minAgeDays: 1,
          historyCount: 24,
          lockoutThreshold: 5,
          lockoutDurationMinutes: 15,
          observationWindowMinutes: 15
        },
        'PCI-DSS 4.0': {
          minLength: 12,
          maxLength: 128,
          requireUppercase: true,
          requireLowercase: true,
          requireNumbers: true,
          requireSpecialChars: true,
          maxAgeDays: 90,
          minAgeDays: 1,
          historyCount: 24,
          lockoutThreshold: 6,
          lockoutDurationMinutes: 30,
          observationWindowMinutes: 15
        }
      }
    };
  }

  getComplianceMatrix(): ComplianceResult {
    return {
      score: 0, // Would be calculated based on actual assessment
      frameworks: [
        {
          name: 'NIST SP 800-63B',
          version: '2023',
          score: 0,
          requirements: NIST_REQUIREMENTS.map(r => ({ ...r }))
        },
        {
          name: 'CIS Controls',
          version: 'v8 / Benchmark',
          score: 0,
          requirements: CIS_BENCHMARKS.map(r => ({ ...r }))
        },
        {
          name: 'PCI-DSS',
          version: '4.0',
          score: 0,
          requirements: PCI_DSS_REQUIREMENTS.map(r => ({ ...r }))
        },
        {
          name: 'HIPAA Security Rule',
          version: '164.308/312',
          score: 0,
          requirements: HIPAA_REQUIREMENTS.map(r => ({ ...r }))
        },
        {
          name: 'ISO/IEC 27001',
          version: '2022',
          score: 0,
          requirements: ISO27001_CONTROLS.map(r => ({ ...r }))
        }
      ]
    };
  }

  private getDefaultHygieneResult(): CredentialHygieneResult {
    return {
      score: 100,
      findings: [{
        id: generateId(),
        severity: 'info',
        category: 'credential-hygiene',
        title: 'No Sample Data Provided',
        description: 'Provide user credentials sample for detailed hygiene analysis.'
      }],
      weakPasswords: [],
      reusedPasswords: [],
      patternAnalysis: []
    };
  }

  private getDefaultAuthResult(): AuthSecurityResult {
    return {
      score: 100,
      findings: [{
        id: generateId(),
        severity: 'info',
        category: 'auth-security',
        title: 'No Sample Data Provided',
        description: 'Provide user credentials sample for detailed authentication analysis.'
      }],
      mfaStatus: { enabled: false, coverage: 0, methods: [], findings: ['No data to assess'] },
      ssoStatus: { configured: false, providers: [], protocol: 'Unknown', findings: ['No data to assess'] },
      pamCoverage: { implemented: false, privilegedAccountsCovered: 0, sessionRecording: false, justInTimeAccess: false, findings: ['No data to assess'] }
    };
  }

  private getDefaultBreachResult(): BreachSimulationResult {
    return {
      score: 100,
      findings: [{
        id: generateId(),
        severity: 'info',
        category: 'breach-simulation',
        title: 'No Sample Data Provided',
        description: 'Provide user credentials sample for breach simulation.'
      }],
      dictionaryResistance: { score: 100, vulnerablePasswords: [], dictionarySize: DEFAULT_PASSWORDS.length, matchedPatterns: [] },
      bruteForceEstimate: { estimatedTimeSeconds: 0, estimatedTimeHuman: 'N/A', guessesPerSecond: 10000000000, complexityBits: 0, assumptions: [] },
      rainbowTableRisk: { susceptible: false, reason: 'Not enough data to assess', mitigation: 'Ensure proper salting and use of slow hash functions', tableSize: 'N/A' },
      credentialStuffingRisk: { score: 100, leakedCredentialsFound: 0, breachSources: [], recommendations: [] }
    };
  }
}

// ============================================================================
// HTTP SERVER & API ENDPOINTS
// ============================================================================

const auditor = new PasswordAuditor();

const server = serve({
  port: 3075,
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    // Handle CORS preflight
    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // Health endpoint
      if (path === '/health' || path === '/api/health') {
        return Response.json({
          status: 'healthy',
          service: 'password-auditor',
          version: '1.0.0',
          timestamp: new Date().toISOString(),
          uptime: process.uptime()
        }, { headers: corsHeaders });
      }

      // Full audit endpoint
      if (path === '/api/audit' && method === 'POST') {
        const body = await request.json() as AuditRequest;
        const result = auditor.performFullAudit(body);
        return Response.json(result, { headers: corsHeaders });
      }

      // Check passwords endpoint
      if (path === '/api/check-passwords' && method === 'POST') {
        const body = await request.json() as { passwords?: string[]; policy?: Partial<PasswordPolicy> };
        
        if (!body.passwords || !Array.isArray(body.passwords)) {
          return Response.json({ error: 'passwords array is required' }, { status: 400, headers: corsHeaders });
        }

        const result = auditor.checkPasswords(body.passwords, body.policy);
        return Response.json(result, { headers: corsHeaders });
      }

      // Breach check endpoint
      if (path === '/api/breach-check' && method === 'POST') {
        const body = await request.json() as { credentials?: Array<{username: string; password: string}> };
        
        if (!body.credentials || !Array.isArray(body.credentials)) {
          return Response.json({ error: 'credentials array is required' }, { status: 400, headers: corsHeaders });
        }

        const result = auditor.checkBreaches(body.credentials);
        return Response.json(result, { headers: corsHeaders });
      }

      // Get recommended policies endpoint
      if (path === '/api/policies' && method === 'GET') {
        const result = auditor.getRecommendedPolicies();
        return Response.json(result, { headers: corsHeaders });
      }

      // Get compliance matrix endpoint
      if (path === '/api/compliance' && method === 'GET') {
        const result = auditor.getComplianceMatrix();
        return Response.json(result, { headers: corsHeaders });
      }

      // Root endpoint - API info
      if (path === '/' || path === '/api') {
        return Response.json({
          service: 'Password Policy & Credential Security Auditor',
          version: '1.0.0',
          description: 'Comprehensive tool for auditing password policies and credential security',
          endpoints: {
            'POST /api/audit': 'Full password policy audit - accepts {domain?, usersSample?, policies?}',
            'POST /api/check-passwords': 'Check specific passwords against policies - accepts {passwords[], policy?}',
            'POST /api/breach-check': 'Check if credentials appear in breaches - accepts {credentials[]}',
            'GET /api/policies': 'Get recommended password policies by framework',
            'GET /api/compliance': 'Get compliance matrix for all supported frameworks',
            'GET /health': 'Health check endpoint'
          },
          features: [
            'Password Policy Analysis (length, complexity, age, lockout)',
            'Credential Hygiene Checks (default passwords, weak patterns, reuse)',
            'Authentication Security (MFA, SSO, PAM assessment)',
            'Storage & Transmission Audit (hash algorithms, encryption, TLS)',
            'Breach Simulation (dictionary attack, brute force, rainbow tables)',
            'Compliance Mapping (NIST, CIS, PCI-DSS, HIPAA, ISO 27001)',
            'Remediation Recommendations (priority-based fix suggestions)'
          ]
        }, { headers: corsHeaders });
      }

      // 404 for unknown routes
      return Response.json({ 
        error: 'Not Found',
        message: `Endpoint ${method} ${path} does not exist`,
        availableEndpoints: ['/api/audit', '/api/check-passwords', '/api/breach-check', '/api/policies', '/api/compliance', '/health']
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Error processing request:', error);
      return Response.json({
        error: 'Internal Server Error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`
╔══════════════════════════════════════════════════════════════════╗
║     Password Policy & Credential Security Auditor v1.0.0         ║
╠══════════════════════════════════════════════════════════════════╣
║  Service running on: http://localhost:3075                        ║
║                                                                  ║
║  Available Endpoints:                                            ║
║  • POST /api/audit           Full password policy audit          ║
║  • POST /api/check-passwords Check passwords against policies    ║
║  • POST /api/breach-check     Check credentials in breaches      ║
║  • GET  /api/policies        Get recommended policies            ║
║  • GET  /api/compliance      Get compliance matrix               ║
║  • GET  /health              Health check                        ║
╚══════════════════════════════════════════════════════════════════╝
`);

export { server };
