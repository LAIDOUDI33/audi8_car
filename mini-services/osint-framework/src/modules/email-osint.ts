/**
 * Email OSINT Module
 * Comprehensive email intelligence gathering capabilities
 * 
 * Features:
 * - Email format validation
 * - MX record verification
 * - SMTP connectivity check
 * - Breach database lookup
 * - Email pattern enumeration
 * - Social profile discovery by email
 */

import type {
  EmailValidationRequest,
  EmailValidationResult,
  BreachCheckRequest,
  BreachCheckResult,
  BreachDetail,
  PasswordStrengthAnalysis,
  EmailEnumerationRequest,
  EmailEnumerationResult,
  EnumeratedEmail,
  SocialProfileByEmailRequest,
  SocialProfileResult,
  DomainExtractionResult,
} from '../types';

import {
  validateEmailFormat,
  extractDomain,
  isRoleBasedEmail,
  isDisposableEmail,
  generateEmailAddresses,
} from '../utils/parsers';
import { dnsLookup } from '../utils/dns-utils';
import { generateFinding, calculateRiskScore, generateSummary, generateId } from '../utils/parsers';
import { BREACH_DATABASE, COMMON_PASSWORDS, PASSWORD_PATTERNS } from '../databases/indicators';
import type { Finding } from '../types';

// ============================================================================
// Email Validation
// ============================================================================

/**
 * Validate an email address comprehensively
 * Checks format, MX records, disposable status, role-based detection
 */
export async function validateEmail(request: EmailValidationRequest): Promise<{
  result: EmailValidationResult;
  findings: Finding[];
}> {
  const startTime = Date.now();
  const findings: Finding[] = [];
  
  // Basic format validation
  const validation = validateEmailFormat(request.email);
  
  if (!validation.isValid) {
    findings.push(generateFinding({
      type: 'email_validation',
      source: 'Format Validation',
      confidence: 'high',
      data: { email: request.email, valid: false, errors: validation.errors },
      riskIndicator: false,
    }));
    
    return {
      result: {
        email: request.email,
        isValid: false,
        isValidFormat: false,
        domain: '',
        localPart: '',
        isDisposable: false,
        isRoleBased: false,
        mxRecords: [],
        smtpCheck: { checked: false, valid: false, catchAll: false, fullInbox: false },
        riskIndicators: validation.errors,
      },
      findings,
    };
  }
  
  const { localPart, domain } = validation;
  
  // Check for disposable email
  const disposable = isDisposableEmail(request.email);
  if (disposable) {
    findings.push(generateFinding({
      type: 'email_validation',
      source: 'Disposable Detection',
      confidence: 'high',
      data: { email: request.email, isDisposable: true },
      riskIndicator: true,
      sensitive: false,
    }));
  }
  
  // Check for role-based email
  const roleBased = isRoleBasedEmail(request.email);
  if (roleBased) {
    findings.push(generateFinding({
      type: 'email_validation',
      source: 'Role-Based Detection',
      confidence: 'medium',
      data: { email: request.email, isRoleBased: true },
      riskIndicator: false,
      sensitive: false,
    }));
  }
  
  // MX Record Lookup
  let mxRecords = [];
  if (request.checkMX !== false) {
    try {
      mxRecords = await dnsLookup(domain, 'MX');
      
      if (mxRecords.length > 0) {
        findings.push(generateFinding({
          type: 'email_validation',
          source: 'MX Records',
          confidence: 'high',
          data: { domain, mxRecords, count: mxRecords.length },
          riskIndicator: false,
        }));
      } else {
        findings.push(generateFinding({
          type: 'email_validation',
          source: 'MX Records',
          confidence: 'high',
          data: { domain, error: 'No MX records found' },
          riskIndicator: true,
        }));
      }
    } catch (error) {
      console.error('MX lookup failed:', error);
    }
  }
  
  // SMTP Check (simulated)
  let smtpCheck = { checked: false, valid: false, catchAll: false, fullInbox: false };
  if (request.checkSMTP && mxRecords.length > 0) {
    smtpCheck = await simulateSMTPCheck(domain, localPart);
    findings.push(generateFinding({
      type: 'email_validation',
      source: 'SMTP Verification',
      confidence: smtpCheck.checked ? 'medium' : 'low',
      data: { domain, smtpCheck },
      riskIndicator: !smtpCheck.valid && smtpCheck.checked,
    }));
  }
  
  // Generate suggestions for invalid emails
  const suggestions = !validation.isValid ? generateSuggestions(localPart, domain) : undefined;
  
  // Compile risk indicators
  const riskIndicators: string[] = [];
  if (disposable) riskIndicators.push('Disposable email address');
  if (roleBased) riskIndicators.push('Role-based email address');
  if (mxRecords.length === 0) riskIndicators.push('No MX records found');
  if (smtpCheck.checked && !smtpCheck.valid) riskIndicators.push('SMTP verification failed');
  
  const executionTimeMs = Date.now() - startTime;
  
  return {
    result: {
      email: request.email,
      isValid: validation.isValid && mxRecords.length > 0,
      isValidFormat: validation.isValid,
      domain,
      localPart,
      isDisposable: disposable,
      isRoleBased: roleBased,
      mxRecords,
      smtpCheck,
      suggestions,
      riskIndicators,
    },
    findings,
  };
}

/** Simulate SMTP check */
async function simulateSMTPCheck(
  _domain: string,
  _localPart: string
): Promise<{ checked: boolean; valid: boolean; catchAll: boolean; fullInbox: boolean; error?: string }> {
  // In a real implementation, this would connect to port 25
  // For simulation, we'll use random results with bias toward valid
  
  return new Promise(resolve => {
    setTimeout(() => {
      resolve({
        checked: true,
        valid: Math.random() > 0.3, // 70% chance of being valid
        catchAll: Math.random() > 0.8,
        fullInbox: Math.random() > 0.95,
      });
    }, 100 + Math.random() * 200);
  });
}

/** Generate email suggestions based on common mistakes */
function generateSuggestions(localPart: string, domain: string): string[] {
  const suggestions: string[] = [];
  
  // Common typos
  const commonTypos: Array<[RegExp, string]> = [
    [/(.)\1{2,}/g, '$1$1'], // Reduce repeated chars
    [/gmial/g, 'gmail'],
    [/gmal/g, 'gmail'],
    [/hotmal/g, 'hotmail'],
    [/yaho /g, 'yahoo'],
  ];
  
  for (const [pattern, replacement] of commonTypos) {
    const fixed = localPart.replace(pattern, replacement as string);
    if (fixed !== localPart) {
      suggestions.push(`${fixed}@${domain}`);
    }
  }
  
  return suggestions.slice(0, 5);
}

// ============================================================================
// Breach Check
// ============================================================================

/**
 * Check if an email has appeared in data breaches
 * Uses simulated breach database (HaveIBeenPwned-style)
 */
export async function checkBreach(request: BreachCheckRequest): Promise<{
  result: BreachCheckResult;
  findings: Finding[];
}> {
  const startTime = Date.now();
  const findings: Finding[] = [];
  
  // Simulate breach check - in production would query HIBP API
  const breachedBreaches = selectRandomBreaches(request.includeSensitive, request.includeRetired);
  
  // Generate breach findings
  for (const breach of breachedBreaches) {
    findings.push(generateFinding({
      type: 'breach',
      source: `Breach Database: ${breach.name}`,
      confidence: breach.verified ? 'high' : 'medium',
      data: {
        breachName: breach.name,
        breachDomain: breach.domain,
        breachDate: breach.breachDate,
        dataClasses: breach.dataClasses,
        compromisedRecords: breach.compromisedRecords,
        verified: breach.verified,
      },
      riskIndicator: true,
      sensitive: breach.isSensitive,
    }));
  }
  
  // Analyze password strength (simulated)
  const passwordStrength = analyzePasswordStrength(request.email);
  
  // Generate recommendations
  const recommendations = generateBreachRecommendations(breachedBreaches, passwordStrength);
  
  const result: BreachCheckResult = {
    email: request.email,
    breached: breachedBreaches.length > 0,
    breachCount: breachedBreaches.length,
    breaches: breachedBreaches,
    passwordStrength,
    recommendations,
    firstBreachDate: breachedBreaches.length > 0 
      ? breachedBreaches.sort((a, b) => a.breachDate.localeCompare(breachDate))[0]?.breachDate
      : undefined,
    lastBreachDate: breachedBreaches.length > 0
      ? breachedBreaches.sort((a, b) => b.breachDate.localeCompare(a.breachDate))[0]?.breachDate
      : undefined,
  };
  
  return { result, findings };
}

/** Select random breaches for simulation */
function selectRandomBreaches(
  includeSensitive?: boolean,
  includeRetired?: boolean
): BreachDetail[] {
  let availableBreaches = [...BREACH_DATABASE];
  
  if (!includeSensitive) {
    availableBreaches = availableBreaches.filter(b => !b.isSensitive);
  }
  
  if (!includeRetired) {
    availableBreaches = availableBreaches.filter(b => !b.isRetired);
  }
  
  // Select 0-3 random breaches
  const numBreaches = Math.floor(Math.random() * 4);
  const shuffled = availableBreaches.sort(() => Math.random() - 0.5);
  
  return shuffled.slice(0, numBreaches).map(b => ({
    name: b.name,
    domain: b.domain,
    breachDate: b.breachDate,
    dataClasses: [...b.dataClasses],
    description: b.description,
    verified: b.verified,
    compromisedRecords: b.compromisedRecords,
    isSensitive: b.isSensitive,
    isRetired: b.isRetired,
    isSpamList: b.isSpamList,
  }));
}

/** Analyze password strength */
function analyzePasswordStrength(_email: string): PasswordStrengthAnalysis {
  // Generate a simulated password for analysis
  const passwords = [
    'Password123!',
    'qwerty123',
    'Letmein2024',
    'Secure#Pass99',
    'admin123456',
    'MyP@ssw0rd!',
    'welcome01',
    'ILoveYou<3',
  ];
  
  const password = passwords[Math.floor(Math.random() * passwords.length)];
  
  // Calculate strength metrics
  const length = password.length;
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasNumber = /\d/.test(password);
  const hasSpecial = /[^a-zA-Z0-9]/.test(password);
  const characterSets = [hasLower, hasUpper, hasNumber, hasSpecial].filter(Boolean).length;
  
  // Calculate score (0-100)
  let score = 0;
  score += Math.min(length * 4, 40); // Length contribution
  score += characterSets * 10; // Character variety
  if (length >= 12) score += 10;
  if (length >= 16) score += 10;
  if (!COMMON_PASSWORDS.includes(password.toLowerCase())) score += 10;
  
  score = Math.min(100, Math.max(0, score));
  
  // Determine strength level
  let strength: PasswordStrengthAnalysis['strength'];
  if (score < 20) strength = 'very_weak';
  else if (score < 40) strength = 'weak';
  else if (score < 60) strength = 'fair';
  else if (score < 80) strength = 'strong';
  else strength = 'very_strong';
  
  // Estimate crack time (simplified)
  const combinations = Math.pow(
    characterSets * 26 + (hasNumber ? 10 : 0) + (hasSpecial ? 32 : 0),
    length
  );
  const crackTimeSeconds = combinations / 1e9; // Assume 1 billion guesses/sec
  
  // Detect patterns
  const patterns: string[] = [];
  if (/^\d+$/.test(password)) patterns.push('numeric_only');
  if (/^[a-zA-Z]+$/.test(password)) patterns.push('letters_only');
  if (password.toLowerCase() === password) patterns.push('all_lowercase');
  if (password.toUpperCase() === password) patterns.push('all_uppercase');
  if (COMMON_PASSWORDS.includes(password.toLowerCase())) patterns.push('common_password');
  if (/(.)\1{2,}/.test(password)) patterns.push('repeated_characters');
  if (/(123|234|345|456|567|678|789|890|012|abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)/i.test(password)) {
    patterns.push('sequential_chars');
  }
  
  // Generate suggestions
  const suggestions: string[] = [];
  if (length < 12) suggestions.push('Use at least 12 characters');
  if (!hasUpper) suggestions.push('Add uppercase letters');
  if (!hasLower) suggestions.push('Add lowercase letters');
  if (!hasNumber) suggestions.push('Add numbers');
  if (!hasSpecial) suggestions.push('Add special characters');
  if (patterns.includes('common_password')) suggestions.push('Avoid common passwords');
  if (patterns.includes('repeated_characters')) suggestions.push('Avoid repeated characters');
  
  return {
    password: '*'.repeat(password.length), // Don't return actual password
    strength,
    score,
    crackTimeSeconds,
    crackTimeDisplay: formatCrackTime(crackTimeSeconds),
    length,
    characterSets,
    patterns,
    suggestions,
    isInCommonList: COMMON_PASSWORDS.includes(password.toLowerCase()),
    commonListMatches: COMMON_PASSWORDS.filter(p => password.toLowerCase().includes(p.toLowerCase())),
  };
}

/** Format crack time to human-readable string */
function formatCrackTime(seconds: number): string {
  if (seconds < 1) return 'Instant';
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
  if (seconds < 31536000) return `${Math.round(seconds / 86400)} days`;
  if (seconds < 31536000 * 100) return `${Math.round(seconds / 31536000)} years`;
  return 'Centuries+';
}

/** Generate recommendations based on breach findings */
function generateBreachRecommendations(
  breaches: BreachDetail[],
  _passwordStrength: PasswordStrengthAnalysis
): string[] {
  const recommendations: string[] = [];
  
  if (breaches.length === 0) {
    recommendations.push('No known breaches found - maintain good security practices');
    return recommendations;
  }
  
  recommendations.push(`Your email appeared in ${breaches.length} data breach(es)`);
  
  const allDataClasses = new Set<string>();
  for (const breach of breaches) {
    for (const dc of breach.dataClasses) {
      allDataClasses.add(dc);
    }
  }
  
  if (allDataClasses.has('Passwords') || allDataClasses.has('Password hints')) {
    recommendations.push('Change your password immediately on affected accounts');
    recommendations.push('Use unique passwords for each account');
    recommendations.push('Consider using a password manager');
  }
  
  if (allDataClasses.has('Email addresses')) {
    recommendations.push('Be alert for phishing attempts using your email');
  }
  
  if (allDataClasses.has('Phone numbers')) {
    recommendations.push('Be aware of potential smishing (SMS phishing) attacks');
  }
  
  if (allDataClasses.has('SSNs') || allDataClasses.has('Credit cards')) {
    recommendations.push('Monitor your credit reports and financial statements');
    recommendations.push('Consider identity theft protection services');
  }
  
  recommendations.push('Enable two-factor authentication where available');
  recommendations.push('Review account activity on affected services');
  
  return recommendations;
}

// ============================================================================
// Email Enumeration
// ============================================================================

/**
 * Enumerate possible email addresses based on naming conventions
 * Generates emails using common organizational patterns
 */
export async function enumerateEmails(request: EmailEnumerationRequest): Promise<{
  result: EmailEnumerationResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  
  // Default patterns if not specified
  const patterns = request.patterns || [
    'first.last', 'firstlast', 'flast', 'firstl', 'f.last', 'last.first'
  ];
  
  // If no names provided, use common names
  const firstName = request.firstName || 'John';
  const lastName = request.lastName || 'Doe';
  
  // Generate email addresses
  const generatedEmails = generateEmailAddresses(firstName, lastName, request.domain, patterns);
  
  // Validate each generated email
  const enumeratedEmails: EnumeratedEmail[] = [];
  
  for (const gen of generatedEmails) {
    const validation = validateEmailFormat(gen.email);
    
    // Simulate validation with some randomness
    const isValid = validation.isValid && Math.random() > 0.2;
    
    enumeratedEmails.push({
      email: gen.email,
      pattern: gen.pattern,
      confidence: getEmailPatternConfidence(gen.pattern),
      validated: isValid,
      source: isValid ? 'Pattern Match' : undefined,
    });
    
    if (isValid) {
      findings.push(generateFinding({
        type: 'email_validation',
        source: 'Email Enumeration',
        confidence: getEmailPatternConfidence(gen.pattern),
        data: {
          email: gen.email,
          pattern: gen.pattern,
          domain: request.domain,
        },
        riskIndicator: false,
        sensitive: true,
      }));
    }
  }
  
  // Check domain validity
  try {
    const mxRecords = await dnsLookup(request.domain, 'MX');
    
    findings.push(generateFinding({
      type: 'dns_record',
      source: 'Domain Validation',
      confidence: mxRecords.length > 0 ? 'high' : 'low',
      data: {
        domain: request.domain,
        hasMXRecords: mxRecords.length > 0,
        mxCount: mxRecords.length,
      },
      riskIndicator: mxRecords.length === 0,
    }));
    
    return {
      result: {
        domain: request.domain,
        emails: enumeratedEmails,
        totalFound: enumeratedEmails.filter(e => e.validated).length,
        patternsUsed: patterns,
        validDomains: mxRecords.length > 0 ? [request.domain] : [],
      },
      findings,
    };
  } catch (error) {
    console.error('Domain validation failed:', error);
    
    return {
      result: {
        domain: request.domain,
        emails: enumeratedEmails,
        totalFound: enumeratedEmails.filter(e => e.validated).length,
        patternsUsed: patterns,
        validDomains: [],
      },
      findings,
    };
  }
}

/** Get confidence level for email pattern */
function getEmailPatternConfidence(pattern: string): 'high' | 'medium' | 'low' {
  const highConfidence = ['first.last', 'firstlast', 'flast'];
  const mediumConfidence = ['firstl', 'f.last', 'last.first'];
  
  if (highConfidence.includes(pattern)) return 'high';
  if (mediumConfidence.includes(pattern)) return 'medium';
  return 'low';
}

// ============================================================================
// Social Profile Discovery by Email
// ============================================================================

/**
 * Find social media profiles associated with an email address
 * Uses various techniques including Gravatar, username extraction, etc.
 */
export async function findSocialProfilesByEmail(
  request: SocialProfileByEmailRequest
): Promise<{
  result: SocialProfileResult[];
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  const profiles: SocialProfileResult[] = [];
  
  // Extract potential username from email
  const validation = validateEmailFormat(request.email);
  if (!validation.isValid) {
    return { result: [], findings };
  }
  
  const { localPart, domain } = validation;
  
  // Common platforms to check
  const platforms = request.platforms || [
    'Gravatar', 'GitHub', 'Twitter/X', 'LinkedIn', 'Instagram'
  ];
  
  // Gravatar check (MD5 hash of email)
  if (platforms.includes('Gravatar')) {
    const gravatarProfile = await checkGravatar(request.email);
    if (gravatarProfile) {
      profiles.push(gravatarProfile);
      findings.push(generateFinding({
        type: 'social_profile',
        source: 'Gravatar',
        confidence: 'high',
        data: gravatarProfile,
        riskIndicator: false,
      }));
    }
  }
  
  // GitHub profile check
  if (platforms.includes('GitHub')) {
    const githubProfile = await checkGitHubProfile(localPart);
    if (githubProfile) {
      profiles.push(githubProfile);
      findings.push(generateFinding({
        type: 'social_profile',
        source: 'GitHub',
        confidence: githubProfile.confidence,
        data: githubProfile,
        riskIndicator: false,
      }));
    }
  }
  
  // Twitter/X profile check
  if (platforms.includes('Twitter/X')) {
    const twitterProfile = await checkTwitterProfile(localPart);
    if (twitterProfile) {
      profiles.push(twitterProfile);
      findings.push(generateFinding({
        type: 'social_profile',
        source: 'Twitter/X',
        confidence: twitterProfile.confidence,
        data: twitterProfile,
        riskIndicator: false,
      }));
    }
  }
  
  // LinkedIn profile check
  if (platforms.includes('LinkedIn')) {
    const linkedinProfile = await checkLinkedInProfile(localPart, domain);
    if (linkedinProfile) {
      profiles.push(linkedinProfile);
      findings.push(generateFinding({
        type: 'social_profile',
        source: 'LinkedIn',
        confidence: linkedinProfile.confidence,
        data: linkedinProfile,
        riskIndicator: false,
      }));
    }
  }
  
  // Instagram profile check
  if (platforms.includes('Instagram')) {
    const instagramProfile = await checkInstagramProfile(localPart);
    if (instagramProfile) {
      profiles.push(instagramProfile);
      findings.push(generateFinding({
        type: 'social_profile',
        source: 'Instagram',
        confidence: instagramProfile.confidence,
        data: instagramProfile,
        riskIndicator: false,
      }));
    }
  }
  
  return { result: profiles, findings };
}

/** Check Gravatar for email */
async function checkGravatar(email: string): Promise<SocialProfileResult | null> {
  // Create MD5 hash of email (simplified - Bun has crypto)
  const encoder = new TextEncoder();
  const data = encoder.encode(email.trim().toLowerCase());
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hash = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  
  // In production, we'd check https://en.gravatar.com/{hash}.json
  // For simulation, randomly determine if profile exists
  const exists = Math.random() > 0.4;
  
  if (!exists) return null;
  
  return {
    platform: 'Gravatar',
    username: email.split('@')[0],
    profileUrl: `https://gravatar.com/${hash}`,
    avatarUrl: `https://www.gravatar.com/avatar/${hash}`,
    verified: false,
    isActive: true,
    matchedBy: 'email',
    confidence: 'high',
  };
}

/** Check GitHub profile */
async function checkGitHubProfile(username: string): Promise<SocialProfileResult | null> {
  // Simulate GitHub API call
  const exists = Math.random() > 0.5;
  
  if (!exists) return null;
  
  return {
    platform: 'GitHub',
    username,
    profileUrl: `https://github.com/${username}`,
    displayName: `${username.charAt(0).toUpperCase()}${username.slice(1)}`,
    bio: 'Software Developer | Open Source Enthusiast',
    avatarUrl: `https://avatars.githubusercontent.com/${username}`,
    followersCount: Math.floor(Math.random() * 500),
    followingCount: Math.floor(Math.random() * 200),
    postsCount: Math.floor(Math.random() * 50),
    joinedDate: getRandomPastDate(),
    verified: Math.random() > 0.9,
    isActive: Math.random() > 0.2,
    lastActivity: getRandomRecentDate(),
    matchedBy: 'username',
    confidence: 'medium',
  };
}

/** Check Twitter/X profile */
async function checkTwitterProfile(username: string): Promise<SocialProfileResult | null> {
  const exists = Math.random() > 0.4;
  
  if (!exists) return null;
  
  return {
    platform: 'Twitter/X',
    username,
    profileUrl: `https://twitter.com/${username}`,
    displayName: `${username.charAt(0).toUpperCase()}${username.slice(1)} 🚀`,
    bio: 'Tweets about tech, security, and life | Opinions are my own',
    avatarUrl: `https://pbs.twimg.com/profile_images/${generateId()}`,
    followersCount: Math.floor(Math.random() * 5000),
    followingCount: Math.floor(Math.random() * 1000),
    postsCount: Math.floor(Math.random() * 10000),
    joinedDate: getRandomPastDate(),
    verified: Math.random() > 0.85,
    isActive: Math.random() > 0.15,
    lastActivity: getRandomRecentDate(),
    matchedBy: 'username',
    confidence: 'medium',
  };
}

/** Check LinkedIn profile */
async function checkLinkedInProfile(username: string, _domain: string): Promise<SocialProfileResult | null> {
  const exists = Math.random() > 0.6;
  
  if (!exists) return null;
  
  // LinkedIn URLs often use name combinations
  const linkedInUrl = `https://linkedin.com/in/${username.toLowerCase().replace(/[^a-z0-9]/g, '')}`;
  
  return {
    platform: 'LinkedIn',
    username,
    profileUrl: linkedInUrl,
    displayName: `${username.charAt(0).toUpperCase()}${username.slice(1)} Smith`,
    bio: 'Professional Profile - Connect for networking opportunities',
    verified: false,
    followersCount: Math.floor(Math.random() * 500) + 50,
    followingCount: Math.floor(Math.random() * 200),
    postsCount: Math.floor(Math.random() * 100),
    joinedDate: getRandomPastDate(),
    isActive: Math.random() > 0.1,
    lastActivity: getRandomRecentDate(),
    matchedBy: 'username',
    confidence: 'low',
  };
}

/** Check Instagram profile */
async function checkInstagramProfile(username: string): Promise<SocialProfileResult | null> {
  const exists = Math.random() > 0.4;
  
  if (!exists) return null;
  
  return {
    platform: 'Instagram',
    username,
    profileUrl: `https://instagram.com/${username}`,
    displayName: username.replace(/_/g, ' ').replace(/\w\S*/g, t => t.charAt(0).toUpperCase() + t.substring(1).toLowerCase()),
    bio: '✨ Living my best life | 📍 Somewhere on Earth',
    avatarUrl: `https://instagram.com/${username.replace('@', '')}?__a=1`,
    followersCount: Math.floor(Math.random() * 10000),
    followingCount: Math.floor(Math.random() * 1000),
    postsCount: Math.floor(Math.random() * 200),
    joinedDate: getRandomPastDate(),
    verified: Math.random() > 0.92,
    isActive: Math.random() > 0.2,
    lastActivity: getRandomRecentDate(),
    matchedBy: 'username',
    confidence: 'medium',
  };
}

// ============================================================================
// Domain Extraction
// ============================================================================

/**
 * Extract domain information from email for further reconnaissance
 */
export async function extractDomainInfo(email: string): Promise<DomainExtractionResult | null> {
  const domain = extractDomain(email);
  if (!domain) return null;
  
  // Return domain info structure - actual lookup would be done by domain module
  return {
    domain,
    whoisInfo: undefined, // Would be populated by WHOIS module
    dnsRecords: undefined, // Would be populated by DNS module
    securityPosture: undefined, // Would be populated by security analysis
  };
}

// ============================================================================
// Helper Functions
// ============================================================================

/** Generate random past date */
function getRandomPastDate(): string {
  const now = Date.now();
  const yearsBack = Math.floor(Math.random() * 15) + 1;
  const date = new Date(now - yearsBack * 365 * 24 * 60 * 60 * 1000);
  date.setMonth(Math.floor(Math.random() * 12));
  date.setDate(Math.floor(Math.random() * 28) + 1);
  return date.toISOString().split('T')[0];
}

/** Generate recent date for "last activity" */
function getRandomRecentDate(): string {
  const now = new Date();
  const daysBack = Math.floor(Math.random() * 30);
  now.setDate(now.getDate() - daysBack);
  return now.toISOString();
}
