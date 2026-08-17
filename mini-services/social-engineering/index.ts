/**
 * Social Engineering Toolkit Service
 * Comprehensive OSINT and social engineering testing toolkit
 * with pretexting, vishing, and spear phishing capabilities
 * Port: 3189
 */

import { serve } from "bun";

const PORT = 3189;

// ============== Types ==============

interface OSINTResult {
  source: string;
  type: 'social' | 'breach' | 'public_record' | 'professional' | 'news' | 'forum';
  data: Record<string, unknown>;
  confidence: number;
  lastUpdated?: string;
}

interface UsernameResult {
  platform: string;
  url: string;
  found: boolean;
  username: string;
  profileUrl?: string;
  avatarUrl?: string;
  bio?: string;
  followers?: number;
  lastActive?: string;
}

interface EmailResult {
  email: string;
  isValid: boolean;
  isDisposable: boolean;
  isBreached: boolean;
  breaches?: string[];
  linkedAccounts?: string[];
  domainInfo?: DomainInfo;
  reputationScore: number;
}

interface DomainInfo {
  domain: string;
  registrar: string;
  creationDate: string;
  expirationDate: string;
  nameservers: string[];
  mxRecords: string[];
  spfRecord?: string;
  dmarcRecord?: string;
  technologies: string[];
  securityScore: number;
}

interface SocialProfile {
  platform: string;
  profileId: string;
  displayName: string;
  bio: string;
  location?: string;
  website?: string;
  followers: number;
  following: number;
  postsCount: number;
  isVerified: boolean;
  lastPostDate?: string;
  profileImage?: string;
  interests: string[];
  connections?: string[];
}

interface PeopleResult {
  name: string;
  aliases: string[];
  emails: string[];
  phones: string[];
  addresses: Address[];
  socialProfiles: SocialProfile[];
  employment: EmploymentHistory[];
  education: EducationHistory[];
  relationships: Relationship[];
  publicRecords: PublicRecord[];
  riskScore: number;
  dataSources: string[];
}

interface Address {
  type: 'home' | 'work' | 'mailing' | 'previous';
  street: string;
  city: string;
  state: string;
  zip: string;
  country: string;
  since?: string;
}

interface EmploymentHistory {
  company: string;
  position: string;
  department?: string;
  startDate: string;
  endDate?: string;
  current: boolean;
}

interface EducationHistory {
  institution: string;
  degree: string;
  field: string;
  startYear: number;
  endYear: number;
}

interface Relationship {
  type: 'spouse' | 'partner' | 'family' | 'friend' | 'colleague' | 'associate';
  name: string;
  connectionStrength: 'strong' | 'moderate' | 'weak';
}

interface PublicRecord {
  type: 'property' | 'court' | 'business' | 'voter' | 'license';
  jurisdiction: string;
  date: string;
  details: Record<string, unknown>;
}

interface PretextScenario {
  id: string;
  name: string;
  category: 'it_support' | 'vendor' | 'executive' | 'hr' | 'finance' | 'delivery' | 'emergency' | 'custom';
  description: string;
  persona: PretextPersona;
  backstory: string;
  objectives: string[];
  talkingPoints: string[];
  riskFactors: string[];
  detectionIndicators: string[];
  difficulty: 'beginner' | 'intermediate' | 'advanced' | 'expert';
  estimatedDuration: number; // minutes
  successRate: number;
  tags: string[];
}

interface PretextPersona {
  name: string;
  role: string;
  company: string;
  department: string;
  phone: string;
  email: string;
  employeeId?: string;
  managerName?: string;
  authorityLevel: 'low' | 'medium' | 'high' | 'executive';
}

interface VishingScript {
  id: string;
  name: string;
  category: 'bank' | 'it_support' | 'irs' | 'tech_support' | 'prize' | 'emergency' | 'survey' | 'vendor';
  scenario: string;
  script: VishingScriptSection[];
  expectedResponses: ExpectedResponse[];
  redFlags: string[];
  complianceNotes: string[];
  duration: number; // minutes
  successRate: number;
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
}

interface VishingScriptSection {
  phase: 'opening' | 'rapport' | 'hook' | 'pressure' | 'close' | 'objection_handling';
  text: string;
  tone: 'urgent' | 'friendly' | 'authoritative' | 'concerned' | 'excited';
  pauseAfter?: number; // seconds
}

interface ExpectedResponse {
  trigger: string;
  response: string;
  followUp?: string;
}

interface PhishingTemplate {
  id: string;
  name: string;
  type: 'spear_phishing' | 'whaling' | 'business_email_compromise' | 'credential_harvesting' | 'malware_delivery';
  subject: string;
  senderName: string;
  senderEmail: string;
  replyTo?: string;
  previewText: string;
  bodyHtml: string;
  bodyText: string;
  indicators: string[];
  targetRole: string;
  urgencyLevel: 'low' | 'medium' | 'high' | 'critical';
  personalizationFields: string[];
  successRate: number;
  tags: string[];
}

interface TargetProfile {
  id: string;
  name: string;
  role: string;
  department: string;
  company: string;
  email: string;
  phone?: string;
  linkedinUrl?: string;
  twitterHandle?: string;
  riskScore: number;
  engagementHistory: EngagementRecord[];
  notes: string;
  osintData: Partial<PeopleResult>;
  customFields: Record<string, string>;
  createdAt: string;
  updatedAt: string;
  status: 'active' | 'paused' | 'completed' | 'excluded';
}

interface EngagementRecord {
  date: string;
  campaignId: string;
  type: 'email' | 'phone' | 'sms' | 'in_person' | 'physical';
  result: 'success' | 'failure' | 'partial' | 'no_response';
  details: string;
  evidence?: string;
}

interface Campaign {
  id: string;
  name: string;
  description: string;
  type: 'pretexting' | 'vishing' | 'phishing' | 'physical' | 'combined';
  status: 'planning' | 'approved' | 'active' | 'paused' | 'completed' | 'cancelled';
  targets: string[]; // target IDs
  scenarios: string[]; // scenario/template IDs
  startDate: string;
  endDate?: string;
  settings: CampaignSettings;
  results: CampaignResults;
  createdBy: string;
  approvedBy?: string;
  createdAt: string;
  updatedAt: string;
}

interface CampaignSettings {
  maxAttemptsPerTarget: number;
  cooldownPeriod: number; // hours
  requireApproval: boolean;
  recordAllInteractions: boolean;
  notifyOnSuccess: boolean;
  emergencyStopEnabled: boolean;
  legalReviewRequired: boolean;
  scopeLimitations: string[];
}

interface CampaignResults {
  totalTargets: number;
  engaged: number;
  successful: number;
  failed: number;
  noResponse: number;
  reported: number;
  averageEngagementTime: number; // minutes
  findings: Finding[];
  lessonsLearned: string[];
}

interface Finding {
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  description: string;
  targetId: string;
  evidence: string;
  remediation: string;
}

interface TrainingMaterial {
  id: string;
  title: string;
  category: 'awareness' | 'detection' | 'response' | 'technical' | 'legal' | 'psychology';
  type: 'article' | 'video' | 'quiz' | 'interactive' | 'document' | 'scenario';
  description: string;
  content: string;
  duration: number; // minutes
  difficulty: 'beginner' | 'intermediate' | 'advanced';
  topics: string[];
  resources: string[];
  quizQuestions?: QuizQuestion[];
}

interface QuizQuestion {
  question: string;
  options: string[];
  correctAnswer: number;
  explanation: string;
}

// ============== Mock Data ==============

const MOCK_PLATFORMS: { platform: string; urlPattern: string }[] = [
  { platform: 'Twitter/X', urlPattern: 'https://twitter.com/{username}' },
  { platform: 'Instagram', urlPattern: 'https://instagram.com/{username}' },
  { platform: 'Facebook', urlPattern: 'https://facebook.com/{username}' },
  { platform: 'LinkedIn', urlPattern: 'https://linkedin.com/in/{username}' },
  { platform: 'GitHub', urlPattern: 'https://github.com/{username}' },
  { platform: 'Reddit', urlPattern: 'https://reddit.com/user/{username}' },
  { platform: 'TikTok', urlPattern: 'https://tiktok.com/@{username}' },
  { platform: 'YouTube', urlPattern: 'https://youtube.com/@{username}' },
  { platform: 'Pinterest', urlPattern: 'https://pinterest.com/{username}' },
  { platform: 'Twitch', urlPattern: 'https://twitch.tv/{username}' },
  { platform: 'Medium', urlPattern: 'https://medium.com/@{username}' },
  { platform: 'Dev.to', urlPattern: 'https://dev.to/{username}' },
  { platform: 'Stack Overflow', urlPattern: 'https://stackoverflow.com/users/{username}' },
  { platform: 'GitLab', urlPattern: 'https://gitlab.com/{username}' },
  { platform: 'Bitbucket', urlPattern: 'https://bitbucket.org/{username}' },
  { platform: 'Docker Hub', urlPattern: 'https://hub.docker.com/u/{username}' },
  { platform: 'npm', urlPattern: 'https://www.npmjs.com/~{username}' },
  { platform: 'PyPI', urlPattern: 'https://pypi.org/user/{username}' },
  { platform: 'Hacker News', urlPattern: 'https://news.ycombinator.com/user?id={username}' },
  { platform: 'Gravatar', urlPattern: 'https://en.gravatar.com/{username}' },
  { platform: 'Keybase', urlPattern: 'https://keybase.io/{username}' },
  { platform: 'Mastodon', urlPattern: 'https://mastodon.social/@{username}' },
  { platform: 'Telegram', urlPattern: 'https://t.me/{username}' },
  { platform: 'Discord (lookup)', urlPattern: 'discord.com/users/{username}' },
  { platform: 'Steam', urlPattern: 'https://steamcommunity.com/id/{username}' },
  { platform: 'Spotify', urlPattern: 'https://open.spotify.com/user/{username}' },
  { platform: 'SoundCloud', urlPattern: 'https://soundcloud.com/{username}' },
  { platform: 'Vimeo', urlPattern: 'https://vimeo.com/{username}' },
  { platform: 'Flickr', urlPattern: 'https://www.flickr.com/people/{username}' },
  { platform: 'Behance', urlPattern: 'https://www.behance.net/{username}' },
  { platform: 'Dribbble', urlPattern: 'https://dribbble.com/{username}' },
  { platform: 'Product Hunt', urlPattern: 'https://www.producthunt.com/@{username}' },
  { platform: 'HackerOne', urlPattern: 'https://hackerone.com/{username}' },
  { platform: 'Bugcrowd', urlPattern: 'https://bugcrowd.com/{username}' },
  { platform: 'TryHackMe', urlPattern: 'https://tryhackme.com/p/{username}' },
  { platform: 'Hack The Box', urlPattern: 'https://app.hackinglab.com/profile/{username}' },
  { platform: 'PentesterLab', urlPattern: 'https://pentesterlab.com/profile/{username}' },
  { platform: 'Exploit-DB Forum', urlPattern: 'https://forums.exploit-db.com/profile/{username}' },
  { platform: '0x00sec', urlPattern: 'https://0x00sec.org/u/{username}' },
  { platform: 'Null Byte', urlPattern: 'https://null-byte.wonderhowto.com/forum/members/{username}' },
  { platform: 'XDA Developers', urlPattern: 'https://forum.xda-developers.com/members/{username}' },
  { platform: 'Ars Technica', urlPattern: 'https://arstechnica.com/civis/members/{username}' },
  { platform: 'Slashdot', urlPattern: 'https://slashdot.org/~{username}' },
  { platform: 'Quora', urlPattern: 'https://www.quora.com/profile/{username}' },
  { platform: 'About.me', urlPattern: 'https://about.me/{username}' },
  { platform: 'Linktree', urlPattern: 'https://linktr.ee/{username}' },
  { platform: 'Carrd', urlPattern: 'https://{username}.carrd.co' },
  { platform: 'WordPress', urlPattern: 'https://{username}.wordpress.com' },
  { platform: 'Blogger', urlPattern: 'https://{username}.blogspot.com' },
  { platform: 'Substack', urlPattern: 'https://{username}.substack.com' },
  { platform: 'Ghost Blog', urlPattern: 'https://{username}.ghost.io' },
  { platform: 'Unsplash', urlPattern: 'https://unsplash.com/@{username}' },
  { platform: 'Pexels', urlPattern: 'https://www.pexels.com/@{username}' },
  { platform: '500px', urlPattern: 'https://500px.com/p/{username}' },
  { platform: 'Imgur', urlPattern: 'https://imgur.com/user/{username}' },
  { platform: '9GAG', urlPattern: 'https://9gag.com/u/{username}' },
  { platform: 'Imgflip', urlPattern: 'https://imgflip.com/user/{username}' },
  { platform: 'Roblox', urlPattern: 'https://www.roblox.com/user.aspx?username={username}' },
  { platform: 'Minecraft', urlPattern: 'https://namemc.com/profile/{username}' },
  { platform: 'Xbox Live', urlPattern: 'https://xboxgamertag.com/search/{username}' },
  { platform: 'PlayStation Network', urlPattern: 'https://psnprofiles.com/{username}' },
  { platform: 'Epic Games', urlPattern: 'https://fortnitetracker.com/profile/all/{username}' },
  { platform: 'Origin/EA', urlPattern: 'https://origin.id/ea/profile/{username}' },
  { platform: 'Ubisoft', urlPattern: 'https://club.ubisoft.com/profile/{username}' },
  { platform: 'SteamRep', urlPattern: 'https://steamrep.com/search?q={username}' },
  { platform: 'FaceIT', urlPattern: 'https://www.faceit.com/en/players/{username}' },
  { platform: 'ESEA', urlPattern: 'https://play.esa.com/users/{username}' },
  { platform: 'Chess.com', urlPattern: 'https://www.chess.com/member/{username}' },
  { platform: 'Lichess', urlPattern: 'https://lichess.org/@{username}' },
  { platform: 'Goodreads', urlPattern: 'https://www.goodreads.com/user/show/{username}' },
  { platform: 'LibraryThing', urlPattern: 'https://www.librarything.com/profile/{username}' },
  { platform: 'Last.fm', urlPattern: 'https://www.last.fm/user/{username}' },
  { platform: 'Bandcamp', urlPattern: 'https://{username}.bandcamp.com' },
  { platform: 'Mixcloud', urlPattern: 'https://www.mixcloud.com/{username}' },
  { platform: 'Anchor/Podcasts', urlPattern: 'https://anchor.fm/{username}' },
  { platform: 'TripAdvisor', urlPattern: 'https://tripadvisor.com/members/{username}' },
  { platform: 'Yelp', urlPattern: 'https://www.yelp.com/user_details?userid={username}' },
  { platform: 'Foursquare', urlPattern: 'https://foursquare.com/{username}' },
  { platform: 'Strava', urlPattern: 'https://www.strava.com/athletes/{username}' },
  { platform: 'RunKeeper', urlPattern: 'https://runkeeper.com/user/{username}' },
  { platform: 'MyFitnessPal', urlPattern: 'https://www.myfitnesspal.com/user/{username}' },
  { platform: 'Fitbit', urlPattern: 'https://www.fitbit.com/user/{username}' },
  { platform: 'Garmin Connect', urlPattern: 'https://connect.garmin.com/modern/profile/{username}' },
  { platform: 'Kaggle', urlPattern: 'https://www.kaggle.com/{username}' },
  { platform: 'Khan Academy', urlPattern: 'https://www.khanacademy.org/profile/{username}' },
  { platform: 'Coursera', urlPattern: 'https://www.coursera.org/user/{username}' },
  { platform: 'Udemy', urlPattern: 'https://www.udemy.com/user/{username}/' },
  { platform: 'edX', urlPattern: 'https://courses.edx.org/users/{username}' },
  { platform: 'Codecademy', urlPattern: 'https://www.codecademy.com/profiles/{username}' },
  { platform: 'freeCodeCamp', urlPattern: 'https://www.freecodecamp.org/{username}' },
  { platform: 'Codeforces', urlPattern: 'https://codeforces.com/profile/{username}' },
  { platform: 'CodeChef', urlPattern: 'https://www.codechef.com/users/{username}' },
  { platform: 'LeetCode', urlPattern: 'https://leetcode.com/{username}/' },
  { platform: 'TopCoder', urlPattern: 'https://community.topcoder.com/tc?module=MemberProfile&cr={username}' },
  { platform: 'InterviewBit', urlPattern: 'https://www.interviewbit.com/profile/{username}' },
  { platform: 'Codewars', urlPattern: 'https://www.codewars.com/users/{username}' },
  { platform: 'Exercism', urlPattern: 'https://exercism.org/profiles/{username}' },
  { platform: 'HackerRank', urlPattern: 'https://hackerrank.com/{username}' },
  { platform: 'Coderbyte', urlPattern: 'https://coderbyte.com/profile/{username}' },
  { platform: 'Replit', urlPattern: 'https://replit.com/@{username}' },
  { platform: 'Glitch', urlPattern: 'https://glitch.com/@{username}' },
  { platform: 'CodeSandbox', urlPattern: 'https://codesandbox.io/u/{username}' },
  { platform: 'JSFiddle', urlPattern: 'https://jsfiddle.net/user/{username}' },
  { platform: 'CodePen', urlPattern: 'https://codepen.io/{username}' },
  { platform: 'Pastebin', urlPattern: 'https://pastebin.com/u/{username}' },
  { platform: 'GitHub Gist', urlPattern: 'https://gist.github.com/{username}' },
  { platform: 'Notion', urlPattern: 'https://www.notion.so/{username}' },
  { platform: 'Evernote', urlPattern: 'https://www.evernote.com/pub/{username}' },
  { platform: 'Pocket', urlPattern: 'https://getpocket.com/@{username}' },
  { platform: 'Instapaper', urlPattern: 'https://www.instapaper.com/u/{username}' },
];

const PRETEXT_TEMPLATES: PretextScenario[] = [
  {
    id: 'pt-001',
    name: 'IT Support - Password Reset',
    category: 'it_support',
    description: 'Impersonate IT helpdesk to obtain credentials or install remote access',
    persona: {
      name: 'Mike Chen',
      role: 'Senior IT Support Specialist',
      company: 'Acme Corp IT Services',
      department: 'Information Technology',
      phone: '+1 (555) 234-5678',
      email: 'mike.chen@acmecorp-it.com',
      employeeId: 'ITS-4827',
      managerName: 'Sarah Johnson, IT Director',
      authorityLevel: 'medium'
    },
    backstory: 'You are calling from the central IT helpdesk regarding an urgent system maintenance issue that requires immediate user action.',
    objectives: ['Obtain current password', 'Get user to visit malicious link', 'Install remote access software'],
    talkingPoints: [
      'We detected unusual activity on your account',
      'Your password expires in 24 hours',
      'There was a security incident that affected your department',
      'I need to verify your credentials before proceeding',
      'This call is being recorded for quality assurance'
    ],
    riskFactors: [
      'User may verify with actual IT department',
      'Caller ID may show different number',
      'Knowledge of internal systems may be tested'
    ],
    detectionIndicators: [
      'Asking for password directly (IT never does this)',
      'Creating urgency without specific details',
      'Unable to provide callback number on internal extension'
    ],
    difficulty: 'intermediate',
    estimatedDuration: 15,
    successRate: 34,
    tags: ['credentials', 'remote-access', 'it-support']
  },
  {
    id: 'pt-002',
    name: 'Vendor - Urgent Invoice',
    category: 'vendor',
    description: 'Pose as existing vendor to redirect payment or obtain sensitive information',
    persona: {
      name: 'Jennifer Martinez',
      role: 'Account Manager',
      company: 'TechSupply Pro Inc.',
      department: 'Finance & Accounts',
      phone: '+1 (555) 876-4321',
      email: 'j.martinez@techsupplypro.com',
      authorityLevel: 'medium'
    },
    backstory: 'You are a long-time vendor contact reaching out about a critical invoice issue that needs immediate resolution.',
    objectives: ['Update payment details', 'Obtain W-9/tax info', 'Confirm purchase orders'],
    talkingPoints: [
      'Our payment system was compromised',
      'We need to update our banking information',
      'Your payment is overdue and will incur penalties',
      'I can offer a discount if paid today'
    ],
    riskFactors: [
      'Finance may have verification procedures',
      'Existing relationship means they know real contacts',
      'Payment changes often require multiple approvals'
    ],
    detectionIndicators: [
      'Requesting banking changes via phone/email only',
      'Creating artificial urgency around payments',
      'Unable to reference specific past transactions accurately'
    ],
    difficulty: 'advanced',
    estimatedDuration: 20,
    successRate: 22,
    tags: ['vendor-fraud', 'payment-diversion', 'bec']
  },
  {
    id: 'pt-003',
    name: 'Executive - CEO Request',
    category: 'executive',
    description: 'Impersonate C-level executive to authorize actions or obtain sensitive data',
    persona: {
      name: 'Robert Thompson',
      role: 'Chief Executive Officer',
      company: 'Target Corporation',
      department: 'Executive Office',
      phone: '+1 (555) 111-2222',
      email: 'r.thompson@targetcorp.com',
      authorityLevel: 'executive'
    },
    backstory: 'You are the CEO making an urgent request that bypasses normal channels due to time sensitivity.',
    objectives: ['Authorize wire transfer', 'Obtain confidential documents', 'Grant system access'],
    talkingPoints: [
      'I am in a meeting and need this done now',
      'Don\'t bother my assistant with this',
      'This is for the board meeting tomorrow',
      'I need you to keep this confidential'
    ],
    riskFactors: [
      'High visibility target - may be reported quickly',
      'Executive assistants are trained to verify',
      'Unusual requests trigger suspicion'
    ],
    detectionIndicators: [
      'Requests that bypass normal approval processes',
      'Pressure to maintain secrecy',
      'Reluctance to use official communication channels'
    ],
    difficulty: 'expert',
    estimatedDuration: 10,
    successRate: 15,
    tags: ['whaling', 'executive-impersonation', 'authority']
  },
  {
    id: 'pt-004',
    name: 'HR - Benefits Update',
    category: 'hr',
    description: 'Pose as HR representative to collect personal information or credentials',
    persona: {
      name: 'Amanda Foster',
      role: 'Senior HR Business Partner',
      company: 'Corporate HR Solutions',
      department: 'Human Resources',
      phone: '+1 (555) 333-4444',
      email: 'a.foster@corporatehr.com',
      authorityLevel: 'medium'
    },
    backstory: 'You are conducting annual benefits enrollment and need to verify/update employee information.',
    objectives: ['Collect SSN', 'Obtain banking info for direct deposit', 'Get list of dependents'],
    talkingPoints: [
      'Open enrollment ends this Friday',
      'You need to verify your SSN for tax purposes',
      'Our records show incorrect bank information',
      'This affects your 401k contributions'
    ],
    riskFactors: [
      'HR processes are well-documented internally',
      'Employees may be cautious with personal data',
      'Benefits season triggers awareness campaigns'
    ],
    detectionIndicators: [
      'Asking for full SSN over phone/email',
      'Unable to provide internal HR portal access',
      'Generic benefits information without specifics'
    ],
    difficulty: 'intermediate',
    estimatedDuration: 12,
    successRate: 28,
    tags: ['hr', 'pii', 'benefits']
  },
  {
    id: 'pt-005',
    name: 'Delivery - Package Redirect',
    category: 'delivery',
    description: 'Fake delivery notification to obtain address verification or install malware',
    persona: {
      name: 'Dave Wilson',
      role: 'Senior Delivery Coordinator',
      company: 'Global Express Logistics',
      department: 'Operations',
      phone: '+1 (555) 555-6666',
      email: 'tracking@globalexpress.com',
      authorityLevel: 'low'
    },
    backstory: 'You are a delivery coordinator trying to resolve an issue with a package that requires recipient action.',
    objectives: ['Verify home address', 'Get recipient to click tracking link', 'Schedule "redelivery"'],
    talkingPoints: [
      'Package couldn\'t be delivered - signature required',
      'Customs needs additional documentation',
      'Address appears incomplete in our system',
      'Click here to reschedule delivery'
    ],
    riskFactors: [
      'Common scam - users may be aware',
      'Legitimate carriers have verification methods',
      'Tracking numbers can be verified'
    ],
    detectionIndicators: [
      'Asking for payment for "customs fees"',
      'Links don\' match legitimate carrier domains',
      'Pressure to act immediately'
    ],
    difficulty: 'beginner',
    estimatedDuration: 8,
    successRate: 42,
    tags: ['delivery', 'malware', 'smishing']
  }
];

const VISHING_TEMPLATES: VishingScript[] = [
  {
    id: 'vs-001',
    name: 'Bank Fraud Alert',
    category: 'bank',
    scenario: 'Call claiming unauthorized transaction detected on victim\'s account',
    script: [
      {
        phase: 'opening',
        text: 'Hello, this is Sarah Williams calling from [Bank Name] Fraud Prevention Department. Am I speaking with [Target Name]?',
        tone: 'concerned',
        pauseAfter: 2
      },
      {
        phase: 'rapport',
        text: 'Thank you for taking my call. I\'m reaching out because we\'ve detected some suspicious activity on your account ending in [last 4 digits]. Your security is our top priority.',
        tone: 'concerned',
        pauseAfter: 1
      },
      {
        phase: 'hook',
        text: 'We noticed a large international transfer attempt of $4,847.32 to an account in [foreign country] at 2:37 AM this morning. Did you authorize this transaction?',
        tone: 'urgent',
        pauseAfter: 3
      },
      {
        phase: 'pressure',
        text: 'I understand this is alarming. The good news is we caught it before it completed. However, I need to verify your identity and secure your account right away before they try again.',
        tone: 'urgent',
        pauseAfter: 1
      },
      {
        phase: 'close',
        text: 'For your security, please provide me with your online banking credentials so I can lock your account and reset your password. Or, I can send you a secure verification link right now.',
        tone: 'authoritative',
        pauseAfter: 2
      }
    ],
    expectedResponses: [
      { trigger: 'No, I didn\'t make that transaction!', response: 'Exactly why we flagged it. Let me walk you through securing your account.' },
      { trigger: 'Is this really the bank?', response: 'Absolutely. You can call the number on the back of your card, but given the urgency, let me help you now.' },
      { trigger: 'I should call you back', response: 'I understand, but your account is still vulnerable. This will only take 2 minutes.' }
    ],
    redFlags: [
      'Real banks never ask for passwords/PINs over phone',
      'Caller ID can be spoofed',
      'Creates urgency to prevent verification'
    ],
    complianceNotes: [
      'Must include disclosure if used for training',
      'Recording consent may be required by jurisdiction',
      'GDPR considerations for EU-based targets'
    ],
    duration: 8,
    successRate: 38,
    difficulty: 'medium'
  },
  {
    id: 'vs-002',
    name: 'Microsoft Tech Support',
    category: 'tech_support',
    scenario: 'Claim computer is infected and offer fake technical support',
    script: [
      {
        phase: 'opening',
        text: 'Good morning/afternoon! This is James from Microsoft Windows Support Team. How are you doing today?',
        tone: 'friendly',
        pauseAfter: 2
      },
      {
        phase: 'hook',
        text: 'The reason I\'m calling is that our servers have been receiving error reports from your Windows license key [XXXX-XXXX-XXXX]. Your computer is showing signs of a serious malware infection.',
        tone: 'concerned',
        pauseAfter: 2
      },
      {
        phase: 'pressure',
        text: 'If we don\'t address this immediately, the malware could steal your passwords, files, and banking information. I can see it\'s already communicating with known command-and-control servers.',
        tone: 'urgent',
        pauseAfter: 1
      },
      {
        phase: 'close',
        text: 'Don\'t worry - I\'m certified to help you right now. Please go to [website] and download our diagnostic tool, then grant me remote access so I can remove the infection.',
        tone: 'authoritative',
        pauseAfter: 2
      }
    ],
    expectedResponses: [
      { trigger: 'I have antivirus software', response: 'This particular strain evades consumer antivirus. Our enterprise tools can detect it.' },
      { trigger: 'How did you get my number?', response: 'When you registered Windows, you agreed to support contact. This is routine.' },
      { trigger: 'This sounds like a scam', response: 'I completely understand your concern. Let me give you my employee ID: MS-[number].' }
    ],
    redFlags: [
      'Microsoft does NOT make unsolicited support calls',
      'Error reports are not monitored in real-time',
      'Never grant remote access to unsolicited callers'
    ],
    complianceNotes: [
      'Microsoft explicitly warns against this scam',
      'May violate computer fraud laws in many jurisdictions',
      'Use only for authorized security testing'
    ],
    duration: 15,
    successRate: 25,
    difficulty: 'easy'
  },
  {
    id: 'vs-003',
    name: 'IRS Tax Audit',
    category: 'irs',
    scenario: 'Claim victim owes back taxes and face arrest if not paid immediately',
    script: [
      {
        phase: 'opening',
        text: 'This is an official notice from the Internal Revenue Service. This call is regarding an enforcement action against you. Do not hang up or legal action will proceed.',
        tone: 'authoritative',
        pauseAfter: 2
      },
      {
        phase: 'hook',
        text: 'Our records show you owe $8,450.00 in back taxes from tax years 2019-2021. A warrant has been issued for your arrest and will be executed within the hour unless you resolve this matter immediately.',
        tone: 'urgent',
        pauseAfter: 3
      },
      {
        phase: 'pressure',
        text: 'You have two options: Option one, we send federal agents to your residence at [address] to arrest you. Option two, you pay the outstanding balance right now over the phone and the warrant is cancelled.',
        tone: 'urgent',
        pauseAfter: 1
      },
      {
        phase: 'close',
        text: 'To resolve this, I need you to provide payment via gift cards - iTunes, Google Play, or Amazon. Go to the nearest store now and call me back when you have the cards. Stay on the line while you travel there.',
        tone: 'authoritative',
        pauseAfter: 2
      }
    ],
    expectedResponses: [
      { trigger: 'I think this is a scam', response: 'Ma\'am/Sir, this is your final warning. The police are already en route to [address].' },
      { trigger: 'Can I get this in writing?', response: 'Due to the urgency, we cannot wait for mail. This must be resolved immediately.' },
      { trigger: 'Let me call my accountant', response: 'Your accountant cannot stop federal arrest warrants. Only immediate payment can resolve this.' }
    ],
    redFlags: [
      'IRS NEVER demands payment by gift card',
      'IRS never threatens immediate arrest over phone',
      'IRS always sends written notices first'
    ],
    complianceNotes: [
      'IRS explicitly warns about this scam',
      'Federal crime to impersonate IRS agent',
      'Use ONLY for authorized security awareness training'
    ],
    duration: 10,
    successRate: 18,
    difficulty: 'hard'
  },
  {
    id: 'vs-004',
    name: 'Prize/Sweepstakes Winner',
    category: 'prize',
    scenario: 'Claim victim won large prize but must pay fees to claim it',
    script: [
      {
        phase: 'opening',
        text: 'Congratulations! Is this [Target Name]? You have been selected as our grand prize winner! You won $25,000 and a brand new car!',
        tone: 'excited',
        pauseAfter: 2
      },
      {
        phase: 'rapport',
        text: 'My name is Lisa and I\'m calling from Publisher\'s Clearing House / [fake organization]. You were entered when you [plausible reason], and your entry was randomly selected from millions!',
        tone: 'excited',
        pauseAfter: 1
      },
      {
        phase: 'hook',
        text: 'Here\'s the exciting part - a camera crew and representative are ready to deliver your prize check TODAY! We just need to finalize a few things first.',
        tone: 'excited',
        pauseAfter: 2
      },
      {
        phase: 'pressure',
        text: 'Before we can release the prize, there\'s a small processing fee of $450 for taxes and insurance. Once you pay this, your prize arrives within 2 hours!',
        tone: 'friendly',
        pauseAfter: 1
      },
      {
        phase: 'close',
        text: 'Can you go to Walmart/Western Union right now and send the fee? Stay on the phone with me - I want to share this moment with you when you receive your prize!',
        tone: 'excited',
        pauseAfter: 2
      }
    ],
    expectedResponses: [
      { trigger: 'I never entered any contest', response: 'You may have been automatically entered through a partner promotion or credit card rewards program!' },
      { trigger: 'This sounds too good to be true', response: 'I completely understand! But this is 100% legitimate - let me give you my supervisor\'s number.' },
      { trigger: 'I don\'t have $450', response: 'No problem! We can accept as little as $100 today and you can pay the rest when you receive your prize!' }
    ],
    redFlags: [
      'Legitimate prizes never require upfront fees',
      'Cannot win contests you didn\'t enter',
      'Pressure to act immediately is a major red flag'
    ],
    complianceNotes: [
      'FTC actively warns against prize scams',
      'Commonly targets elderly populations',
      'Use for awareness training only'
    ],
    duration: 12,
    successRate: 32,
    difficulty: 'easy'
  }
];

const PHISHING_TEMPLATES: PhishingTemplate[] = [
  {
    id: 'ph-001',
    name: 'Password Expiration Notice',
    type: 'credential_harvesting',
    subject: 'Action Required: Your password expires in 24 hours',
    senderName: 'IT Help Desk',
    senderEmail: 'helpdesk@company.com',
    replyTo: 'helpdesk-verify@malicious-domain.com',
    previewText: 'Update your password now to avoid service interruption',
    bodyHtml: `<div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
<h2 style="color: #c0392b;">⚠️ Password Expiration Warning</h2>
<p>Dear {{firstName}},</p>
<p>Your network password will expire in <strong>24 hours</strong>. Failure to update will result in loss of access to:</p>
<ul>
<li>Email (Outlook/Webmail)</li>
<li>VPN connectivity</li>
<li>All cloud applications</li>
<li>Internal systems</li>
</ul>
<p><a href="{{phishingLink}}" style="background: #007bff; color: white; padding: 12px 24px; text-decoration: none; border-radius: 4px;">Update Password Now</a></p>
<p>If the button doesn't work, copy this link: {{phishingLink}}</p>
<p style="color: #666; font-size: 12px;">This is an automated message. Contact helpdesk@company.com for assistance.</p>
</div>`,
    bodyText: `Password Expiration Warning

Dear {{firstName}},

Your network password will expire in 24 hours. Failure to update will result in loss of access to:
- Email (Outlook/Webmail)
- VPN connectivity
- All cloud applications
- Internal systems

Update Password Now: {{phishingLink}}

This is an automated message. Contact helpdesk@company.com for assistance.`,
    indicators: [
      'Reply-to address differs from sender',
      'Link URL doesn\'t match displayed domain',
      'Urgency language ("24 hours", "immediate")',
      'Generic greeting allows template reuse'
    ],
    targetRole: 'All Employees',
    urgencyLevel: 'high',
    personalizationFields: ['firstName', 'lastName', 'email', 'department'],
    successRate: 45,
    tags: ['credentials', 'password', 'internal']
  },
  {
    id: 'ph-002',
    name: 'CEO Wire Transfer Request',
    type: 'business_email_compromise',
    subject: 'URGENT: Confidential - Wire Transfer Approval Needed',
    senderName: 'John Smith, CEO',
    senderEmail: 'john.smith@company.com',
    replyTo: 'jsmith-private@secure-email-service.com',
    previewText: 'I need this handled discreetly before the board meeting',
    bodyHtml: `<div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
<p>{{recipientName}},</p>
<p>I need you to process an urgent wire transfer for an acquisition opportunity. Details below:</p>
<table style="border-collapse: collapse; width: 100%;">
<tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Amount:</strong></td><td style="padding: 8px; border: 1px solid #ddd;">$127,500.00 USD</td></tr>
<tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Beneficiary:</strong></td><td style="padding: 8px; border: 1px solid #ddd;">Global Ventures Ltd.</td></tr>
<tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Bank:</strong></td><td style="padding: 8px; border: 1px solid #ddd;">First International Bank</td></tr>
<tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Account:</strong></td><td style="padding: 8px; border: 1px solid #ddd;">****7892 (full details attached)</td></tr>
</table>
<p>This is <strong>CONFIDENTIAL</strong>. Do not discuss with anyone including finance team until complete. I'm in meetings all day.</p>
<p>Please confirm once processed. Need this done <strong>TODAY</strong>.</p>
<p>Best,<br>John</p>
</div>`,
    bodyText: `{{recipientName}},

I need you to process an urgent wire transfer for an acquisition opportunity.

Amount: $127,500.00 USD
Beneficiary: Global Ventures Ltd.
Bank: First International Bank

This is CONFIDENTIAL. Do not discuss with anyone including finance team until complete.

Please confirm once processed. Need this done TODAY.

Best,
John`,
    indicators: [
      'Unusual request from executive',
      'Demands secrecy/silence',
      'Pressure for immediate action',
      'Reply-to uses external email service',
      'No normal approval workflow mentioned'
    ],
    targetRole: 'Finance/AP Clerk',
    urgencyLevel: 'critical',
    personalizationFields: ['recipientName', 'position', 'department'],
    successRate: 28,
    tags: ['bec', 'whaling', 'wire-transfer', 'executive']
  },
  {
    id: 'ph-003',
    name: 'Document Sharing Notification',
    type: 'credential_harvesting',
    subject: '{{senderName}} shared a document with you',
    senderName: 'SharePoint Online',
    senderEmail: 'sharepoint-online@noreply.sharepoint.com',
    replyTo: 'notifications@sharepoint-verify.com',
    previewText: '{{fileName}} is waiting for you',
    bodyHtml: `<div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
<div style="background: #f0f0f0; padding: 20px; border-radius: 8px; text-align: center;">
<img src="https://img.icons8.com/color/96/microsoft-sharepoint.png" alt="SharePoint" style="width: 48px;">
<h2>Document Shared With You</h2>
</div>
<p><strong>{{senderName}}</strong> ({{senderEmail}}) has shared a document with you:</p>
<div style="border: 1px solid #ddd; padding: 16px; border-radius: 4px; background: #fafafa;">
<p style="margin: 0;"><strong>{{fileName}}</strong></p>
<p style="margin: 4px 0 0 0; color: #666; font-size: 14px;">{{fileSize}} • {{fileType}} • Modified {{modifiedDate}}</p>
</div>
<a href="{{phishingLink}}" style="display: inline-block; background: #0078d4; color: white; padding: 12px 32px; text-decoration: none; border-radius: 4px; margin: 16px 0;">Open Document</a>
<p style="color: #666; font-size: 12px;">This link expires in 7 days. Having trouble? <a href="{{phishingLink}}">Get help</a></p>
</div>`,
    bodyText: `Document Shared With You

{{senderName}} ({{senderEmail}}) has shared a document with you:

{{fileName}}
{{fileSize}} • {{fileType}}

Open Document: {{phishingLink}}

This link expires in 7 days.`,
    indicators: [
      'Sender domain looks official but isn\'t exact Microsoft domain',
      'Generic SharePoint branding',
      'Link leads to credential harvesting page',
      'Creates curiosity about document content'
    ],
    targetRole: 'All Employees',
    urgencyLevel: 'medium',
    personalizationFields: ['senderName', 'senderEmail', 'fileName', 'fileSize', 'fileType', 'modifiedDate'],
    successRate: 52,
    tags: ['sharepoint', 'document', 'credentials', 'office365']
  }
];

const TRAINING_MATERIALS: TrainingMaterial[] = [
  {
    id: 'tr-001',
    title: 'Recognizing Social Engineering Attacks',
    category: 'awareness',
    type: 'article',
    description: 'Comprehensive guide to identifying and responding to social engineering attempts in various forms.',
    content: `# Recognizing Social Engineering Attacks

## What is Social Engineering?
Social engineering is the art of manipulating people into performing actions or divulging confidential information. Unlike technical hacking, social engineering targets the human element - often considered the weakest link in security.

## Common Types of Social Engineering

### 1. Phishing
**Definition:** Fraudulent attempts to obtain sensitive information by disguising as a trustworthy entity.

**Red Flags:**
- Urgent or threatening language
- Requests for personal/financial information
- Suspicious sender addresses
- Generic greetings
- Links that don't match the supposed sender

### 2. Vishing (Voice Phishing)
**Definition:** Phone-based social engineering attacks.

**Red Flags:**
- Callers creating false urgency
- Requests for passwords or PINs
- Threats of consequences for non-compliance
- Offers that seem too good to be true
- Callers refusing to provide callback numbers

### 3. Pretexting
**Definition:** Creating a fabricated scenario (pretext) to steal information.

**Common Pretexts:**
- IT support needing to "verify" your account
- Vendor asking to update payment information
- Executive requesting urgent wire transfers
- HR needing to update benefits information

### 4. Baiting
**Definition:** Offering something enticing to lure victims.

**Examples:**
- USB drives labeled "Payroll" or "Confidential"
- Free downloads of "leaked" movies/software
- Job offers that seem too good to be true

## The OODA Loop for Social Engineering Defense

### Observe
- Watch for red flags in communications
- Note unusual requests or urgency
- Verify sender identities independently

### Orient
- Assess the legitimacy of the request
- Consider if this follows normal procedures
- Evaluate potential consequences

### Decide
- Determine appropriate response
- Choose verification method
- Plan next steps

### Act
- Report suspicious activity
- Verify through trusted channels
- Document the interaction

## Reporting Procedures

If you suspect a social engineering attack:

1. **DO NOT** engage further with the attacker
2. **DO NOT** click links or open attachments
3. **DO** report to your security team immediately
4. **DO** preserve evidence (emails, phone logs)

## Resources
- Internal Security Portal: security.company.com
- Security Hotline: ext. 4357 (HELP)
- Report Phishing: phishing@company.com`,
    duration: 30,
    difficulty: 'beginner',
    topics: ['social-engineering', 'phishing', 'vishing', 'awareness', 'security-basics'],
    resources: ['https://www.cisa.gov/stopransomware/social-engineering', 'https://www.sans.org/security-awareness-training/resources'],
    quizQuestions: [
      {
        question: 'What is the primary goal of social engineering?',
        options: ['To hack computers directly', 'To manipulate people into revealing information', 'To break physical locks', 'To intercept network traffic'],
        correctAnswer: 1,
        explanation: 'Social engineering targets the human element rather than technical systems.'
      },
      {
        question: 'Which is a red flag for a phishing email?',
        options: ['Professional formatting', 'Urgent language demanding immediate action', 'Company logo present', 'Correct spelling throughout'],
        correctAnswer: 1,
        explanation: 'Urgency is a common tactic used to pressure victims into acting without thinking critically.'
      },
      {
        question: 'What should you do if you receive a suspicious call from "IT support"?',
        options: ['Give them your password to verify', 'Hang up and call IT using the official number', 'Provide your employee ID only', 'Transfer them to your manager'],
        correctAnswer: 1,
        explanation: 'Always verify callers through official channels, never use numbers provided by the caller.'
      }
    ]
  },
  {
    id: 'tr-002',
    title: 'Advanced Pretext Detection Techniques',
    category: 'detection',
    type: 'interactive',
    description: 'Interactive module teaching advanced techniques for detecting and analyzing pretexting scenarios.',
    content: `# Advanced Pretext Detection

## Understanding the Pretext
A pretext is the fictional scenario an attacker creates to establish credibility and trust. Effective pretexts contain:
- A plausible backstory
- Authority or expertise
- Legitimate-sounding reasons for the request
- Pressure to comply without verification

## Analyzing Pretext Elements

### 1. Identity Verification
Ask yourself:
- Can this person's identity be verified independently?
- Does their story check out with publicly available information?
- Are they reluctant to provide verification?

### 2. Request Analysis
Evaluate:
- Is this request normal for their claimed role?
- Would this normally require additional approvals?
- What happens if I refuse or delay?

### 3. Urgency Assessment
Consider:
- Why must this happen NOW?
- What are the consequences of delay?
- Is the urgency manufactured?

## Case Studies

### Case Study 1: The IT Support Call
**Scenario:** Caller claims to be from IT, says your password was compromised.

**Analysis:**
- Real IT would never ask for your password
- They would use official channels (ticket system, portal)
- They wouldn't create panic about "compromised" accounts

**Response:** Hang up, call IT from official directory.

### Case Study 2: The Vendor Update
**Scenario:** Email from "existing vendor" saying payment details changed.

**Analysis:**
- Use existing contact information to verify
- Check if email domain matches previous communications
- Payment changes should require multiple verifications

**Response:** Call vendor using known good phone number.

## Detection Checklist
☐ Verify identity through independent channel
☐ Question unusual requests
☐ Check for urgency manipulation
☐ Follow established procedures
☐ When in doubt, escalate to security team`,
    duration: 45,
    difficulty: 'advanced',
    topics: ['pretexting', 'detection', 'analysis', 'incident-response'],
    resources: [],
    quizQuestions: []
  },
  {
    id: 'tr-003',
    title: 'Vishing Defense Workshop',
    category: 'response',
    type: 'video',
    description: 'Video workshop demonstrating real vishing calls and proper defensive responses.',
    content: `# Vishing Defense Workshop

## Video Content Outline

### Module 1: Introduction to Vishing (5 min)
- Definition and scope
- Statistics and impact
- Why vishing works

### Module 2: Common Vishing Scenarios (15 min)
- Bank fraud alerts
- Tech support scams
- IRS/government impersonation
- Prize/winnings scams
- Family emergency scams

### Module 3: Red Flag Recognition (10 min)
- Voice analysis techniques
- Script patterns
- Psychological manipulation tactics
- Pressure points attackers exploit

### Module 4: Defensive Responses (10 min)
- Sample responses to common scripts
- When to hang up
- How to verify callers
- Documentation best practices

### Module 5: Practice Scenarios (5 min)
- Interactive role-play examples
- Group discussion questions

## Key Takeaways
1. Never provide sensitive information to unsolicited callers
2. Always verify through independent channels
3. Trust your instincts - if it feels wrong, it probably is
4. Report all suspected vishing attempts`,
    duration: 45,
    difficulty: 'intermediate',
    topics: ['vishing', 'phone-security', 'defense', 'scams'],
    resources: ['https://www.ftc.gov/phishing'],
    quizQuestions: []
  },
  {
    id: 'tr-004',
    title: 'Legal and Ethical Considerations',
    category: 'legal',
    type: 'document',
    description: 'Legal framework governing social engineering testing and authorization requirements.',
    content: `# Legal and Ethical Framework

## Authorization Requirements

### Written Authorization Must Include:
- Scope of testing
- Specific targets (if applicable)
- Methods to be used
- Timeline and duration
- Data handling procedures
- Incident reporting procedures
- Points of contact

## Legal Considerations

### United States Laws
- **CFAA (Computer Fraud and Abuse Act):** Unauthorized access to computer systems
- **Wire Fraud Statutes:** Using communications for fraudulent schemes
- **Identity Theft Laws:** Impersonation of individuals
- **State-specific laws:** Vary by jurisdiction

### International Considerations
- **GDPR (EU):** Data protection and privacy
- **Various national cybercrime laws**

## Ethical Guidelines

### Professional Conduct
1. Never exceed authorized scope
2. Minimize harm to targets
3. Protect collected data
4. Report findings responsibly
5. Respect target privacy where possible

### Testing Boundaries
- Do not cause lasting harm
- Do not damage systems or data
- Do not expose vulnerabilities to others
- Stop immediately upon request

## Documentation Requirements
- Maintain detailed logs
- Preserve evidence properly
- Create comprehensive reports
- Obtain sign-offs

## When to Stop
- If unauthorized access occurs
- If legal boundaries approached
- If target requests cessation
- If safety concerns arise`,
    duration: 60,
    difficulty: 'advanced',
    topics: ['legal', 'ethics', 'compliance', 'authorization', 'professionalism'],
    resources: ['https://www.isc2.org/Ethics', 'https://www.first.org/'],
    quizQuestions: []
  },
  {
    id: 'tr-005',
    title: 'Psychology of Manipulation',
    category: 'psychology',
    type: 'article',
    description: 'Understanding psychological principles exploited in social engineering attacks.',
    content: `# Psychology of Social Engineering

## Cialdini's Principles of Influence

### 1. Reciprocity
**Attack Use:** Offering something free (help, information) creates obligation.

**Defense:** Recognize when someone gives unexpectedly - what do they want?

### 2. Commitment and Consistency
**Attack Use:** Getting small commitments leads to larger ones.

**Defense:** Each request should be evaluated independently.

### 3. Social Proof
**Attack Use:** "Everyone else is doing it" or "Your colleague already complied."

**Defense:** Don't follow the crowd blindly - verify independently.

### 4. Authority
**Attack Use:** Impersonating executives, IT, government officials.

**Defense:** Verify authority through official channels.

### 5. Liking
**Attack Use:** Building rapport, flattery, similarity.

**Defense:** Be wary of strangers who seem too friendly too fast.

### 6. Scarcity
**Attack Use:** Limited time offers, "only you" were selected.

**Defense:** Take time - real opportunities don't disappear instantly.

## Cognitive Biases Exploited

### Urgency Bias
Pressure to decide quickly reduces critical thinking.

### Authority Bias
Automatic deference to perceived authority figures.

### Halo Effect
Positive traits (friendliness) extend to unverified characteristics.

### Sunk Cost Fallacy
Continuing engagement because you've already invested time.

## Emotional Triggers
- Fear (account compromise, arrest, loss)
- Greed (prizes, opportunities)
- Curiosity (who sent this?)
- Helpfulness (wanting to assist)
- Guilt (causing problems if you don't comply)

## Building Resilience
1. Pause before acting
2. Verify through multiple channels
3. Question emotional responses
4. Follow procedures consistently
5. Trust but verify`,
    duration: 40,
    difficulty: 'intermediate',
    topics: ['psychology', 'manipulation', 'behavioral-science', 'defense'],
    resources: ['https://www.influenceatwork.com/principles-of-persuasion/'],
    quizQuestions: [
      {
        question: 'Which principle explains why "limited time" offers work?',
        options: ['Reciprocity', 'Scarcity', 'Authority', 'Social Proof'],
        correctAnswer: 1,
        explanation: 'Scarcity creates urgency and fear of missing out, reducing careful consideration.'
      },
      {
        question: 'Why do attackers often impersonate authority figures?',
        options: ['They enjoy power', 'Authority bias causes automatic deference', 'It\'s easier technically', 'Authorities have more information'],
        correctAnswer: 1,
        explanation: 'People tend to comply with authority figures without sufficient questioning.'
      }
    ]
  }
];

// In-memory storage
let targets: TargetProfile[] = [
  {
    id: 'tgt-001',
    name: 'Alice Johnson',
    role: 'Financial Controller',
    department: 'Finance',
    company: 'Demo Corporation',
    email: 'alice.johnson@democorp.com',
    phone: '+1 (555) 123-4567',
    linkedinUrl: 'https://linkedin.com/in/alicejohnson',
    twitterHandle: '@alicej_financial',
    riskScore: 85,
    engagementHistory: [],
    notes: 'Primary target for BEC testing. Has authority to approve wires up to $50K.',
    osintData: {},
    customFields: {'maxApprovalAmount': '$50,000'},
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    status: 'active'
  },
  {
    id: 'tgt-002',
    name: 'Bob Smith',
    role: 'System Administrator',
    department: 'IT',
    company: 'Demo Corporation',
    email: 'bob.smith@democorp.com',
    phone: '+1 (555) 234-5678',
    linkedinUrl: 'https://linkedin.com/in/bobsmithit',
    riskScore: 72,
    engagementHistory: [],
    notes: 'IT admin with domain admin privileges. Target for credential harvesting.',
    osintData: {},
    customFields: {'privilegeLevel': 'Domain Admin'},
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    status: 'active'
  },
  {
    id: 'tgt-003',
    name: 'Carol White',
    role: 'Executive Assistant to CEO',
    department: 'Executive',
    company: 'Demo Corporation',
    email: 'carol.white@democorp.com',
    phone: '+1 (555) 345-6789',
    linkedinUrl: 'https://linkedin.com/in/carolwhite',
    riskScore: 90,
    engagementHistory: [],
    notes: 'Has direct access to CEO calendar and email. High-value whaling target.',
    osintData: {},
    customFields: {'executiveAccess': 'CEO'},
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    status: 'active'
  }
];

let campaigns: Campaign[] = [
  {
    id: 'cmp-001',
    name: 'Q1 Phishing Assessment',
    description: 'Quarterly phishing simulation targeting Finance and Executive departments',
    type: 'phishing',
    status: 'completed',
    targets: ['tgt-001', 'tgt-003'],
    scenarios: ['ph-001', 'ph-002'],
    startDate: '2024-01-15T09:00:00Z',
    endDate: '2024-01-19T17:00:00Z',
    settings: {
      maxAttemptsPerTarget: 3,
      cooldownPeriod: 24,
      requireApproval: true,
      recordAllInteractions: true,
      notifyOnSuccess: true,
      emergencyStopEnabled: true,
      legalReviewRequired: true,
      scopeLimitations: ['No actual data collection', 'Training mode only']
    },
    results: {
      totalTargets: 2,
      engaged: 2,
      successful: 1,
      failed: 0,
      noResponse: 1,
      reported: 1,
      averageEngagementTime: 4.5,
      findings: [
        {
          severity: 'high',
          category: 'Credential Disclosure',
          description: 'Target clicked link and entered credentials on simulated page',
          targetId: 'tgt-001',
          evidence: 'Screenshot captured, credentials logged (simulated)',
          remediation: 'Immediate security awareness briefing scheduled'
        }
      ],
      lessonsLearned: [
        'Finance team needs targeted phishing training',
        'CEO assistant correctly identified and reported attack'
      ]
    },
    createdBy: 'Security Team',
    approvedBy: 'CISO Office',
    createdAt: '2024-01-10T10:00:00Z',
    updatedAt: '2024-01-19T17:30:00Z'
  },
  {
    id: 'cmp-002',
    name: 'Vishing Awareness Test',
    description: 'Test employee susceptibility to phone-based social engineering',
    type: 'vishing',
    status: 'active',
    targets: ['tgt-002'],
    scenarios: ['vs-001', 'vs-002'],
    startDate: '2024-02-01T09:00:00Z',
    settings: {
      maxAttemptsPerTarget: 2,
      cooldownPeriod: 48,
      requireApproval: true,
      recordAllInteractions: true,
      notifyOnSuccess: true,
      emergencyStopEnabled: true,
      legalReviewRequired: true,
      scopeLimitations: ['Calls recorded', 'Maximum 10 minutes per call']
    },
    results: {
      totalTargets: 1,
      engaged: 1,
      successful: 0,
      failed: 0,
      noResponse: 0,
      reported: 1,
      averageEngagementTime: 3.2,
      findings: [],
      lessonsLearned: []
    },
    createdBy: 'Security Team',
    approvedBy: 'CISO Office',
    createdAt: '2024-01-28T14:00:00Z',
    updatedAt: '2024-02-01T09:15:00Z'
  }
];

// ============== Helper Functions ==============

function generateId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
}

function simulateUsernameSearch(username: string): UsernameResult[] {
  return MOCK_PLATFORMS.map((platform, index) => ({
    platform: platform.platform,
    url: platform.urlPattern.replace('{username}', username),
    found: Math.random() > 0.6, // ~40% found rate for demo
    username,
    profileUrl: Math.random() > 0.6 ? platform.urlPattern.replace('{username}', username) : undefined,
    avatarUrl: Math.random() > 0.8 ? `https://i.pravatar.cc/150?u=${index}` : undefined,
    bio: Math.random() > 0.7 ? `Sample bio for ${username} on ${platform.platform}` : undefined,
    followers: Math.random() > 0.6 ? Math.floor(Math.random() * 10000) : undefined,
    lastActive: Math.random() > 0.5 ? new Date(Date.now() - Math.floor(Math.random() * 30) * 86400000).toISOString() : undefined
  }));
}

function simulateEmailLookup(email: string): EmailResult {
  const domain = email.split('@')[1];
  return {
    email,
    isValid: /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email),
    isDisposable: ['tempmail.com', 'guerrillamail.com', '10minutemail.com'].some(d => domain.includes(d)),
    isBreached: Math.random() > 0.5,
    breaches: Math.random() > 0.5 ? ['LinkedIn (2021)', 'Adobe (2013)', 'HaveIBeenPwned verified'] : undefined,
    linkedAccounts: ['LinkedIn', 'Twitter', 'GitHub'].slice(0, Math.floor(Math.random() * 3) + 1),
    domainInfo: {
      domain,
      registrar: ['GoDaddy', 'Namecheap', 'Google Domains', 'AWS Route53'][Math.floor(Math.random() * 4)],
      creationDate: '2019-05-15',
      expirationDate: '2025-05-15',
      nameservers: [`ns1.${domain}`, `ns2.${domain}`],
      mxRecords: [`mail.${domain}`],
      spfRecord: 'v=spf1 include:_spf.google.com ~all',
      dmarcRecord: 'v=DMARC1; p=none; rua=mailto:dmarc@' + domain,
      technologies: ['Google Workspace', 'Cloudflare', 'WordPress'],
      securityScore: Math.floor(Math.random() * 40) + 60
    },
    reputationScore: Math.floor(Math.random() * 40) + 60
  };
}

function simulateDomainRecon(domain: string): DomainInfo {
  return {
    domain,
    registrar: ['GoDaddy', 'Namecheap', 'Google Domains', 'AWS Route53', 'Network Solutions'][Math.floor(Math.random() * 5)],
    creationDate: '2018-03-20',
    expirationDate: '2026-03-20',
    nameservers: [`ns1.${domain}`, `ns2.${domain}`, `ns3.${domain}`],
    mxRecords: [`mail1.${domain}`, `mail2.${domain}`],
    spfRecord: 'v=spf1 ip4:192.0.2.0/24 include:_spf.google.com include:_spf.microsoft.com ~all',
    dmarcRecord: 'v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc-reports@' + domain + '; ruf=mailto:dmarc-forensics@' + domain,
    technologies: ['Nginx', 'React', 'Node.js', 'Cloudflare CDN', 'Google Analytics', 'WordPress REST API'],
    securityScore: Math.floor(Math.random() * 50) + 50
  };
}

function simulateSocialProfiling(query: string): SocialProfile[] {
  const platforms = ['Twitter/X', 'LinkedIn', 'Instagram', 'Facebook', 'GitHub'];
  return platforms.map(platform => ({
    platform,
    profileId: `${platform.toLowerCase()}_${query}`,
    displayName: `${query.charAt(0).toUpperCase() + query.slice(1)} ${['Smith', 'Johnson', 'Williams', 'Brown', 'Jones'][Math.floor(Math.random() * 5)]}`,
    bio: `Professional profile for ${query}. Interested in technology, cybersecurity, and innovation.`,
    location: ['New York, NY', 'San Francisco, CA', 'London, UK', 'Remote'][Math.floor(Math.random() * 4)],
    website: `https://${query.toLowerCase()}.com`,
    followers: Math.floor(Math.random() * 50000) + 100,
    following: Math.floor(Math.random() * 1000) + 50,
    postsCount: Math.floor(Math.random() * 5000) + 10,
    isVerified: Math.random() > 0.8,
    lastPostDate: new Date(Date.now() - Math.floor(Math.random() * 7) * 86400000).toISOString(),
    profileImage: `https://i.pravatar.cc/200?u=${query}`,
    interests: ['Cybersecurity', 'Technology', 'Innovation', 'Networking', 'AI/ML'].slice(0, Math.floor(Math.random() * 4) + 2),
    connections: ['Jane Doe', 'Mike Chen', 'Sarah Johnson'].slice(0, Math.floor(Math.random() * 3) + 1)
  }));
}

function simulatePeopleSearch(query: string): PeopleResult {
  return {
    name: query,
    aliases: [`${query.split(' ')[0]} ${['M.', 'A.', 'J.'][Math.floor(Math.random() * 3)]} ${query.split(' ')[1] || ''}`.trim()],
    emails: [`${query.toLowerCase().replace(' ', '.')}@gmail.com`, `${query.toLowerCase().replace(' ', '.')}@outlook.com`],
    phones: [`+1 (${Math.floor(Math.random() * 900) + 100}) ${Math.floor(Math.random() * 900) + 100}-${Math.floor(Math.random() * 9000) + 1000}`],
    addresses: [{
      type: 'home',
      street: `${Math.floor(Math.random() * 9999) + 1} Main St`,
      city: ['New York', 'Los Angeles', 'Chicago', 'Houston'][Math.floor(Math.random() * 4)],
      state: ['NY', 'CA', 'IL', 'TX'][Math.floor(Math.random() * 4)],
      zip: `${Math.floor(Math.random() * 90000) + 10000}`,
      country: 'US',
      since: '2019'
    }],
    socialProfiles: simulateSocialProfiling(query).slice(0, 3),
    employment: [{
      company: 'Example Corp',
      position: 'Software Engineer',
      department: 'Engineering',
      startDate: '2020-06',
      current: true
    }],
    education: [{
      institution: 'State University',
      degree: 'Bachelor of Science',
      field: 'Computer Science',
      startYear: 2016,
      endYear: 2020
    }],
    relationships: [{
      type: 'colleague',
      name: 'John Doe',
      connectionStrength: 'strong'
    }],
    publicRecords: [{
      type: 'property',
      jurisdiction: 'County Records',
      date: '2019-03-15',
      details: { propertyType: 'Residential', assessedValue: '$350,000' }
    }],
    riskScore: Math.floor(Math.random() * 60) + 40,
    dataSources: ['Public Records', 'Social Media', 'Data Aggregators', 'Professional Networks']
  };
}

// ============== Server ==============

const server = serve({
  port: PORT,
  async fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // Root endpoint
      if (path === '/' && method === 'GET') {
        return Response.json({
          service: 'Social Engineering Toolkit',
          version: '1.0.0',
          port: PORT,
          description: 'Comprehensive OSINT and social engineering testing toolkit',
          endpoints: {
            health: '/api/health',
            osint: {
              search: '/api/osint/search',
              username: '/api/osint/username',
              email: '/api/osint/email',
              domain: '/api/osint/domain',
              social: '/api/osint/social',
              people: '/api/osint/people'
            },
            pretext: {
              build: '/api/pretext/build (POST)',
              templates: '/api/pretext/templates',
              customize: '/api/pretext/customize (POST)'
            },
            vishing: {
              script: '/api/vishing/script (POST)',
              templates: '/api/vishing/templates',
              simulate: '/api/vishing/simulate (POST)'
            },
            phishing: {
              template: '/api/phishing/template (POST)'
            },
            targets: {
              profile: '/api/targets/profile',
              add: '/api/targets/add (POST)',
              list: '/api/targets/list'
            },
            campaigns: {
              create: '/api/campaigns/create (POST)',
              list: '/api/campaigns',
              detail: '/api/campaigns/:id'
            },
            reports: {
              engagement: '/api/reports/engagement'
            },
            resources: {
              training: '/api/resources/training'
            }
          }
        }, { headers: corsHeaders });
      }

      // Health check
      if (path === '/api/health') {
        return Response.json({
          status: 'healthy',
          timestamp: new Date().toISOString(),
          uptime: process.uptime(),
          version: '1.0.0',
          features: {
            osint: true,
            pretexting: true,
            vishing: true,
            phishing: true,
            targetManagement: true,
            campaignManagement: true,
            reporting: true,
            training: true
          }
        }, { headers: corsHeaders });
      }

      // ========== OSINT Endpoints ==========

      // General OSINT search
      if (path === '/api/osint/search' && method === 'GET') {
        const query = url.searchParams.get('q');
        if (!query) {
          return Response.json({ error: 'Query parameter "q" is required' }, { status: 400, headers: corsHeaders });
        }
        
        const results: OSINTResult[] = [
          {
            source: 'Social Media',
            type: 'social',
            data: { platforms: ['Twitter', 'LinkedIn', 'GitHub'], mentions: Math.floor(Math.random() * 100) + 1 },
            confidence: 85,
            lastUpdated: new Date().toISOString()
          },
          {
            source: 'Data Breach Database',
            type: 'breach',
            data: { breachesFound: Math.random() > 0.5 ? 2 : 0, lastBreach: '2021-04' },
            confidence: 92,
            lastUpdated: new Date().toISOString()
          },
          {
            source: 'Public Records',
            type: 'public_record',
            data: { recordsFound: 3, types: ['Property', 'Business Registration'] },
            confidence: 78,
            lastUpdated: new Date().toISOString()
          },
          {
            source: 'Professional Networks',
            type: 'professional',
            data: { companies: ['Example Corp'], positions: ['Engineer'] },
            confidence: 88,
            lastUpdated: new Date().toISOString()
          },
          {
            source: 'News Articles',
            type: 'news',
            data: { articles: Math.floor(Math.random() * 5), sentiment: 'neutral' },
            confidence: 70,
            lastUpdated: new Date().toISOString()
          }
        ];

        return Response.json({
          query,
          results,
          summary: {
            totalSources: results.length,
            highConfidence: results.filter(r => r.confidence >= 80).length,
            overallRiskScore: Math.floor(Math.random() * 40) + 40
          }
        }, { headers: corsHeaders });
      }

      // Username enumeration
      if (path === '/api/osint/username' && method === 'GET') {
        const username = url.searchParams.get('username');
        if (!username) {
          return Response.json({ error: 'Username parameter is required' }, { status: 400, headers: corsHeaders });
        }

        const results = simulateUsernameSearch(username);
        const found = results.filter(r => r.found);

        return Response.json({
          username,
          searchedPlatforms: results.length,
          found: found.length,
          notFound: results.length - found.length,
          results,
          riskAssessment: {
            usernameReuse: found.length > 5 ? 'HIGH' : found.length > 2 ? 'MEDIUM' : 'LOW',
            exposureLevel: found.length / results.length,
            recommendations: found.length > 5 
              ? ['Consider unique usernames per platform', 'Enable 2FA on all accounts'] 
              : ['Good username diversity', 'Continue monitoring']
          }
        }, { headers: corsHeaders });
      }

      // Email lookup
      if (path === '/api/osint/email' && method === 'GET') {
        const email = url.searchParams.get('email');
        if (!email) {
          return Response.json({ error: 'Email parameter is required' }, { status: 400, headers: corsHeaders });
        }

        const result = simulateEmailLookup(email);

        return Response.json({
          ...result,
          assessment: {
            riskLevel: result.riskScore < 50 ? 'LOW' : result.riskScore < 70 ? 'MEDIUM' : 'HIGH',
            recommendations: result.isBreached 
              ? ['Password change recommended on all accounts', 'Enable breach monitoring'] 
              : ['Continue monitoring', 'Use unique email per service']
          }
        }, { headers: corsHeaders });
      }

      // Domain reconnaissance
      if (path === '/api/osint/domain' && method === 'GET') {
        const domain = url.searchParams.get('domain');
        if (!domain) {
          return Response.json({ error: 'Domain parameter is required' }, { status: 400, headers: corsHeaders });
        }

        const result = simulateDomainRecon(domain);

        return Response.json({
          ...result,
          assessment: {
            securityGrade: result.securityScore >= 80 ? 'A' : result.securityScore >= 60 ? 'B' : result.securityScore >= 40 ? 'C' : 'D',
            recommendations: !result.dmarcRecord?.includes('p=reject')
              ? ['Implement strict DMARC policy (p=reject)']
              : ['Good email security posture'],
            exposedServices: result.technologies.filter(t => ['WordPress', 'phpMyAdmin', 'Admin Panel'].includes(t))
          },
          employees: {
            estimated: Math.floor(Math.random() * 500) + 50,
            foundOnLinkedIn: Math.floor(Math.random() * 100) + 10,
            sampleEmails: [`contact@${domain}`, `info@${domain}`, `support@${domain}`]
          }
        }, { headers: corsHeaders });
      }

      // Social media profiling
      if (path === '/api/osint/social' && method === 'GET') {
        const query = url.searchParams.get('q');
        const platform = url.searchParams.get('platform');
        
        if (!query) {
          return Response.json({ error: 'Query parameter "q" is required' }, { status: 400, headers: corsHeaders });
        }

        let profiles = simulateSocialProfiling(query);
        if (platform) {
          profiles = profiles.filter(p => p.platform.toLowerCase().includes(platform.toLowerCase()));
        }

        return Response.json({
          query,
          platform: platform || 'all',
          profiles,
          aggregatedData: {
            commonInterests: [...new Set(profiles.flatMap(p => p.interests))],
            locations: [...new Set(profiles.map(p => p.location).filter(Boolean))],
            totalFollowers: profiles.reduce((sum, p) => sum + p.followers, 0),
            verifiedAccounts: profiles.filter(p => p.isVerified).length
          }
        }, { headers: corsHeaders });
      }

      // People search
      if (path === '/api/osint/people' && method === 'GET') {
        const query = url.searchParams.get('q');
        if (!query) {
          return Response.json({ error: 'Query parameter "q" is required' }, { status: 400, headersHeaders: corsHeaders });
        }

        const result = simulatePeopleSearch(query);

        return Response.json({
          query,
          result,
          privacyRecommendations: result.riskScore > 70
            ? ['High exposure detected - review public profiles', 'Consider removing personal data from public sources']
            : ['Moderate exposure - continue monitoring']
        }, { headers: corsHeaders });
      }

      // ========== Pretext Endpoints ==========

      // Build pretext scenario
      if (path === '/api/pretext/build' && method === 'POST') {
        const body = await req.json();
        const { category, targetRole, objective, companyName } = body;

        const baseTemplate = PRETEXT_TEMPLATES.find(t => t.category === category) || PRETEXT_TEMPLATES[0];
        
        const customPretext: PretextScenario = {
          ...baseTemplate,
          id: generateId('cpt'),
          name: body.name || `Custom ${category} Scenario`,
          persona: {
            ...baseTemplate.persona,
            company: companyName || baseTemplate.persona.company,
            role: targetRole || baseTemplate.persona.role
          },
          objectives: objective ? [objective, ...baseTemplate.objectives.slice(1)] : baseTemplate.objectives,
          backstory: body.backstory || baseTemplate.backdrop || baseTemplate.backstory,
          createdAt: new Date().toISOString()
        };

        return Response.json({
          success: true,
          pretext: customPretext,
          tips: [
            'Research your target thoroughly before engagement',
            'Prepare answers for likely questions',
            'Have exit strategy ready if challenged',
            'Document everything for post-engagement analysis'
          ]
        }, { headers: corsHeaders });
      }

      // Get pretext templates
      if (path === '/api/pretext/templates' && method === 'GET') {
        const category = url.searchParams.get('category');
        let templates = PRETEXT_TEMPLATES;
        if (category) {
          templates = templates.filter(t => t.category === category);
        }

        return Response.json({
          templates,
          categories: [...new Set(PRETEXT_TEMPLATES.map(t => t.category))],
          totalTemplates: templates.length
        }, { headers: corsHeaders });
      }

      // Customize pretext
      if (path === '/api/pretext/customize' && method === 'POST') {
        const body = await req.json();
        const { templateId, customizations } = body;

        const template = PRETEXT_TEMPLATES.find(t => t.id === templateId);
        if (!template) {
          return Response.json({ error: 'Template not found' }, { status: 404, headers: corsHeaders });
        }

        const customized = {
          ...template,
          ...customizations,
          id: generateId('cust'),
          persona: { ...template.persona, ...(customizations.persona || {}) },
          createdAt: new Date().toISOString()
        };

        return Response.json({
          success: true,
          originalTemplate: template.id,
          customizedPretext: customized,
          warnings: customizations.persona?.authorityLevel === 'executive'
            ? ['Executive impersonation carries higher risk and legal scrutiny']
            : []
        }, { headers: corsHeaders });
      }

      // ========== Vishing Endpoints ==========

      // Generate vishing script
      if (path === '/api/vishing/script' && method === 'POST') {
        const body = await req.json();
        const { category, targetName, targetPhone, companyName } = body;

        const baseTemplate = VISHING_TEMPLATES.find(v => v.category === category) || VISHING_TEMPLATES[0];
        
        const customScript: VishingScript = {
          ...baseTemplate,
          id: generateId('vs'),
          script: baseTemplate.script.map(section => ({
            ...section,
            text: section.text
              .replace('[Target Name]', targetName || '[Target Name]')
              .replace('[Bank Name]', companyName || 'Your Bank')
              .replace('[last 4 digits]', '****')
              .replace('[foreign country]', 'unknown location')
              .replace('[address]', 'your registered address')
          })),
          customizations: {
            targetName,
            targetPhone,
            companyName,
            createdAt: new Date().toISOString()
          }
        };

        return Response.json({
          success: true,
          script: customScript,
          bestPractices: [
            'Practice the script multiple times before engagement',
            'Be prepared for unexpected questions',
            'Keep calm if challenged - have prepared deflections',
            'Record calls for post-analysis (with proper authorization)'
          ]
        }, { headers: corsHeaders });
      }

      // Get vishing templates
      if (path === '/api/vishing/templates' && method === 'GET') {
        const category = url.searchParams.get('category');
        let templates = VISHING_TEMPLATES;
        if (category) {
          templates = templates.filter(t => t.category === category);
        }

        return Response.json({
          templates,
          categories: [...new Set(VISHING_TEMPLATES.map(t => t.category))],
          totalTemplates: templates.length
        }, { headers: corsHeaders });
      }

      // Simulate vishing call
      if (path === '/api/vishing/simulate' && method === 'POST') {
        const body = await req.json();
        const { scriptId, targetResponses, duration } = body;

        const script = VISHING_TEMPLATES.find(s => s.id === scriptId) || VISHING_TEMPLATES[0];
        
        const phasesCompleted = targetResponses ? Object.keys(targetResponses).length : 0;
        const totalPhases = script.script.length;
        const successProbability = (phasesCompleted / totalPhases) * 100;

        const simulation = {
          id: generateId('sim'),
          scriptId: script.name,
          startTime: new Date().toISOString(),
          endTime: new Date(Date.now() + (duration || 300) * 1000).toISOString(),
          duration: duration || 300,
          phases: script.script.map((phase, index) => ({
            phase: phase.phase,
            delivered: true,
            targetResponse: targetResponses?.[phase.phase] || null,
            outcome: targetResponses?.[phase.phase] 
              ? Math.random() > 0.3 ? 'positive' : 'negative'
              : 'no_response',
            timestamp: new Date(Date.now() + index * 60000).toISOString()
          })),
          result: {
            outcome: successProbability > 70 ? 'SUCCESS' : successProbability > 40 ? 'PARTIAL' : 'FAILURE',
            successProbability: Math.round(successProbability),
            phasesCompleted,
            totalPhases,
            dataObtained: successProbability > 70 
              ? ['Credentials disclosed', 'Sensitive information obtained']
              : successProbability > 40 
                ? ['Partial information obtained']
                : [],
            targetSuspicionLevel: successProbability < 40 ? 'HIGH' : successProbability < 70 ? 'MODERATE' : 'LOW'
          },
          recommendations: successProbability < 40
            ? ['Target showed strong resistance - consider alternative approach', 'Review script for improvement opportunities']
            : ['Target was receptive - document successful techniques for future reference']
        };

        return Response.json({
          success: true,
          simulation
        }, { headers: corsHeaders });
      }

      // ========== Phishing Endpoints ==========

      // Create spear phishing template
      if (path === '/api/phishing/template' && method === 'POST') {
        const body = await req.json();
        const { type, targetInfo, customization } = body;

        const baseTemplate = PHISHING_TEMPLATES.find(p => p.type === type) || PHISHING_TEMPLATES[0];
        
        const customTemplate: PhishingTemplate = {
          ...baseTemplate,
          id: generateId('ph'),
          name: customization?.name || `Custom ${type} Template`,
          subject: baseTemplate.subject
            .replace('{{firstName}}', targetInfo?.firstName || 'Valued')
            .replace('{{senderName}}', targetInfo?.senderName || 'Colleague'),
          bodyHtml: baseTemplate.bodyHtml
            .replace(/\{\{firstName\}\}/g, targetInfo?.firstName || 'Valued')
            .replace(/\{\{lastName\}\}/g, targetInfo?.lastName || 'Customer')
            .replace(/\{\{email\}\}/g, targetInfo?.email || 'customer@example.com')
            .replace(/\{\{department\}\}/g, targetInfo?.department || 'Department')
            .replace(/\{\{phishingLink\}\}/g, customization?.phishingLink || 'https://example.com/verify'),
          bodyText: baseTemplate.bodyText
            .replace(/\{\{firstName\}\}/g, targetInfo?.firstName || 'Valued')
            .replace(/\{\{phishingLink\}\}/g, customization?.phishingLink || 'https://example.com/verify'),
          senderEmail: customization?.senderEmail || baseTemplate.senderEmail,
          createdAt: new Date().toISOString()
        };

        return Response.json({
          success: true,
          template: customTemplate,
          qualityCheck: {
            spamScore: Math.floor(Math.random() * 3) + 1,
            likelihoodOfDelivery: Math.floor(Math.random() * 30) + 70,
            indicatorsPresent: customTemplate.indicators.length,
            tips: [
              'Test spam score before sending',
              'Use legitimate-looking domains when possible',
              'Personalization increases success rates significantly'
            ]
          }
        }, { headers: corsHeaders });
      }

      // ========== Target Management Endpoints ==========

      // Get target profile
      if (path === '/api/targets/profile' && method === 'GET') {
        const targetId = url.searchParams.get('id');
        const email = url.searchParams.get('email');

        let target = null;
        if (targetId) {
          target = targets.find(t => t.id === targetId);
        } else if (email) {
          target = targets.find(t => t.email === email);
        }

        if (!target) {
          return Response.json({ error: 'Target not found' }, { status: 404, headers: corsHeaders });
        }

        // Enrich with simulated OSINT data
        const enrichedTarget = {
          ...target,
          osintData: target.osintData || simulatePeopleSearch(target.name),
          recommendations: target.riskScore > 80
            ? ['High-value target - prioritize for advanced testing', 'Consider multi-vector approach']
            : ['Standard engagement approach suitable']
        };

        return Response.json({
          target: enrichedTarget
        }, { headers: corsHeaders });
      }

      // Add target
      if (path === '/api/targets/add' && method === 'POST') {
        const body = await req.json();
        const { name, role, department, company, email, phone, notes } = body;

        if (!name || !email) {
          return Response.json({ error: 'Name and email are required' }, { status: 400, headers: corsHeaders });
        }

        const newTarget: TargetProfile = {
          id: generateId('tgt'),
          name,
          role: role || '',
          department: department || '',
          company: company || '',
          email,
          phone,
          linkedinUrl: body.linkedinUrl,
          twitterHandle: body.twitterHandle,
          riskScore: calculateRiskScore(role, department),
          engagementHistory: [],
          notes: notes || '',
          osintData: {},
          customFields: body.customFields || {},
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          status: 'active'
        };

        targets.push(newTarget);

        return Response.json({
          success: true,
          target: newTarget,
          message: 'Target added successfully',
          totalTargets: targets.length
        }, { headers: corsHeaders });
      }

      // List targets
      if (path === '/api/targets/list' && method === 'GET') {
        const status = url.searchParams.get('status');
        const search = url.searchParams.get('search');
        const limit = parseInt(url.searchParams.get('limit') || '50');
        const offset = parseInt(url.searchParams.get('offset') || '0');

        let filteredTargets = [...targets];

        if (status) {
          filteredTargets = filteredTargets.filter(t => t.status === status);
        }
        if (search) {
          const searchLower = search.toLowerCase();
          filteredTargets = filteredTargets.filter(t =>
            t.name.toLowerCase().includes(searchLower) ||
            t.email.toLowerCase().includes(searchLower) ||
            t.role.toLowerCase().includes(searchLower) ||
            t.department.toLowerCase().includes(searchLower)
          );
        }

        const paginatedTargets = filteredTargets.slice(offset, offset + limit);

        return Response.json({
          targets: paginatedTargets,
          pagination: {
            total: filteredTargets.length,
            limit,
            offset,
            hasMore: offset + limit < filteredTargets.length
          },
          statistics: {
            total: targets.length,
            active: targets.filter(t => t.status === 'active').length,
            highRisk: targets.filter(t => t.riskScore >= 75).length,
            avgRiskScore: Math.round(targets.reduce((sum, t) => sum + t.riskScore, 0) / targets.length)
          }
        }, { headers: corsHeaders });
      }

      // ========== Campaign Endpoints ==========

      // Create campaign
      if (path === '/api/campaigns/create' && method === 'POST') {
        const body = await req.json();
        const { name, description, type, targetIds, scenarioIds, settings } = body;

        if (!name || !type || !targetIds?.length) {
          return Response.json({ error: 'Name, type, and at least one target are required' }, { status: 400, headers: corsHeaders });
        }

        const newCampaign: Campaign = {
          id: generateId('cmp'),
          name,
          description: description || '',
          type,
          status: 'planning',
          targets: targetIds,
          scenarios: scenarioIds || [],
          startDate: body.startDate || new Date().toISOString(),
          settings: {
            maxAttemptsPerTarget: 3,
            cooldownPeriod: 24,
            requireApproval: true,
            recordAllInteractions: true,
            notifyOnSuccess: true,
            emergencyStopEnabled: true,
            legalReviewRequired: true,
            scopeLimitations: [],
            ...settings
          },
          results: {
            totalTargets: targetIds.length,
            engaged: 0,
            successful: 0,
            failed: 0,
            noResponse: targetIds.length,
            reported: 0,
            averageEngagementTime: 0,
            findings: [],
            lessonsLearned: []
          },
          createdBy: body.createdBy || 'Security Team',
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };

        campaigns.push(newCampaign);

        return Response.json({
          success: true,
          campaign: newCampaign,
          message: 'Campaign created successfully',
          nextSteps: [
            'Review campaign configuration',
            'Obtain necessary approvals',
            'Prepare engagement materials',
            'Schedule kickoff meeting'
          ]
        }, { headers: corsHeaders });
      }

      // List campaigns
      if (path === '/api/campaigns' && method === 'GET') {
        const status = url.searchParams.get('status');
        const type = url.searchParams.get('type');
        let filteredCampaigns = [...campaigns];

        if (status) {
          filteredCampaigns = filteredCampaigns.filter(c => c.status === status);
        }
        if (type) {
          filteredCampaigns = filteredCampaigns.filter(c => c.type === type);
        }

        return Response.json({
          campaigns: filteredCampaigns,
          statistics: {
            total: campaigns.length,
            byStatus: {
              planning: campaigns.filter(c => c.status === 'planning').length,
              approved: campaigns.filter(c => c.status === 'approved').length,
              active: campaigns.filter(c => c.status === 'active').length,
              completed: campaigns.filter(c => c.status === 'completed').length
            },
            byType: {
              phishing: campaigns.filter(c => c.type === 'phishing').length,
              vishing: campaigns.filter(c => c.type === 'vishing').length,
              pretexting: campaigns.filter(c => c.type === 'pretexting').length,
              combined: campaigns.filter(c => c.type === 'combined').length
            },
            overallSuccessRate: campaigns.reduce((sum, c) => sum + (c.results.successful / Math.max(c.results.totalTargets, 1)) * 100, 0) / Math.max(campaigns.length, 1)
          }
        }, { headers: corsHeaders });
      }

      // Get campaign details
      if (path.startsWith('/api/campaigns/') && method === 'GET') {
        const campaignId = path.split('/')[3];
        const campaign = campaigns.find(c => c.id === campaignId);

        if (!campaign) {
          return Response.json({ error: 'Campaign not found' }, { status: 404, headers: corsHeaders });
        }

        // Enrich with target details
        const enrichedTargets = campaign.targets.map(targetId => {
          const target = targets.find(t => t.id === targetId);
          return target || { id: targetId, name: 'Unknown Target' };
        });

        return Response.json({
          campaign: {
            ...campaign,
            targetDetails: enrichedTargets,
            timeline: generateCampaignTimeline(campaign)
          }
        }, { headers: corsHeaders });
      }

      // ========== Reports Endpoint ==========

      // Engagement reports
      if (path === '/api/reports/engagement' && method === 'GET') {
        const campaignId = url.searchParams.get('campaignId');
        const startDate = url.searchParams.get('startDate');
        const endDate = url.searchParams.get('endDate');

        let relevantCampaigns = [...campaigns];
        if (campaignId) {
          relevantCampaigns = relevantCampaigns.filter(c => c.id === campaignId);
        }
        if (startDate) {
          relevantCampaigns = relevantCampaigns.filter(c => c.startDate >= startDate);
        }
        if (endDate) {
          relevantCampaigns = relevantCampaigns.filter(c => c.startDate <= endDate);
        }

        const report = {
          generatedAt: new Date().toISOString(),
          period: { startDate: startDate || 'all time', endDate: endDate || 'present' },
          summary: {
            totalCampaigns: relevantCampaigns.length,
            totalTargets: relevantCampaigns.reduce((sum, c) => sum + c.results.totalTargets, 0),
            totalEngaged: relevantCampaigns.reduce((sum, c) => sum + c.results.engaged, 0),
            totalSuccessful: relevantCampaigns.reduce((sum, c) => sum + c.results.successful, 0),
            totalReported: relevantCampaigns.reduce((sum, c) => sum + c.results.reported, 0),
            overallSuccessRate: relevantCampaigns.length > 0
              ? Math.round(relevantCampaigns.reduce((sum, c) => sum + (c.results.successful / Math.max(c.results.totalTargets, 1)), 0) / relevantCampaigns.length * 100)
              : 0
          },
          byType: {
            phishing: filterCampaignsByType(relevantCampaigns, 'phishing'),
            vishing: filterCampaignsByType(relevantCampaigns, 'vishing'),
            pretexting: filterCampaignsByType(relevantCampaigns, 'pretexting')
          },
          findings: relevantCampaigns.flatMap(c => c.results.findings).map(f => ({
            ...f,
            campaignId: relevantCampaigns.find(c => c.results.findings.includes(f))?.id
          })),
          recommendations: generateRecommendations(relevantCampaigns)
        };

        return Response.json(report, { headers: corsHeaders });
      }

      // ========== Training Resources ==========

      // Get training materials
      if (path === '/api/resources/training' && method === 'GET') {
        const category = url.searchParams.get('category');
        const type = url.searchParams.get('type');
        let materials = [...TRAINING_MATERIALS];

        if (category) {
          materials = materials.filter(m => m.category === category);
        }
        if (type) {
          materials = materials.filter(m => m.type === type);
        }

        return Response.json({
          materials,
          categories: [...new Set(TRAINING_MATERIALS.map(m => m.category))],
          types: [...new Set(TRAINING_MATERIALS.map(m => m.type))],
          totalMaterials: materials.length,
          totalDuration: materials.reduce((sum, m) => sum + m.duration, 0)
        }, { headers: corsHeaders });
      }

      // 404 for unknown routes
      return Response.json({
        error: 'Endpoint not found',
        availableEndpoints: {
          root: '/',
          health: '/api/health',
          osint: ['/api/osint/search', '/api/osint/username', '/api/osint/email', '/api/osint/domain', '/api/osint/social', '/api/osint/people'],
          pretext: ['/api/pretext/build', '/api/pretext/templates', '/api/pretext/customize'],
          vishing: ['/api/vishing/script', '/api/vishing/templates', '/api/vishing/simulate'],
          phishing: ['/api/phishing/template'],
          targets: ['/api/targets/profile', '/api/targets/add', '/api/targets/list'],
          campaigns: ['/api/campaigns/create', '/api/campaigns', '/api/campaigns/:id'],
          reports: ['/api/reports/engagement'],
          resources: ['/api/resources/training']
        }
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Server error:', error);
      return Response.json({
        error: 'Internal server error',
        message: error.message
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`🎭 Social Engineering Toolkit running on http://localhost:${PORT}`);

// Helper functions
function calculateRiskScore(role: string, department: string): number {
  let score = 50;
  
  const highRiskRoles = ['ceo', 'cfo', 'cto', 'cio', 'president', 'director', 'vp', 'executive'];
  const mediumRiskRoles = ['manager', 'supervisor', 'admin', 'administrator', 'controller'];
  
  if (highRiskRoles.some(r => role.toLowerCase().includes(r))) score += 30;
  else if (mediumRiskRoles.some(r => role.toLowerCase().includes(r))) score += 15;
  
  const highRiskDepts = ['finance', 'executive', 'hr', 'legal', 'it'];
  if (highRiskDepts.some(d => department?.toLowerCase().includes(d))) score += 15;
  
  return Math.min(score, 100);
}

function filterCampaignsByType(campaigns: Campaign[], type: string) {
  const filtered = campaigns.filter(c => c.type === type);
  return {
    count: filtered.length,
    totalTargets: filtered.reduce((sum, c) => sum + c.results.totalTargets, 0),
    engaged: filtered.reduce((sum, c) => sum + c.results.engaged, 0),
    successful: filtered.reduce((sum, c) => sum + c.results.successful, 0),
    successRate: filtered.length > 0
      ? Math.round(filtered.reduce((sum, c) => sum + (c.results.successful / Math.max(c.results.totalTargets, 1)), 0) / filtered.length * 100)
      : 0
  };
}

function generateCampaignTimeline(campaign: Campaign) {
  const timeline = [];
  
  timeline.push({
    event: 'Campaign Created',
    date: campaign.createdAt,
    type: 'info'
  });
  
  if (campaign.approvedBy) {
    timeline.push({
      event: 'Campaign Approved',
      date: campaign.startDate,
      type: 'success'
    });
  }
  
  if (campaign.actualStart) {
    timeline.push({
      event: 'Campaign Started',
      date: campaign.actualStart,
      type: 'warning'
    });
  }
  
  if (campaign.results.engaged > 0) {
    timeline.push({
      event: `First Engagement (${campaign.results.engaged} targets)`,
      date: new Date(new Date(campaign.startDate).getTime() + 86400000).toISOString(),
      type: 'info'
    });
  }
  
  if (campaign.status === 'completed') {
    timeline.push({
      event: 'Campaign Completed',
      date: campaign.updatedAt,
      type: 'success'
    });
  }
  
  return timeline;
}

function generateRecommendations(campaigns: Campaign[]): string[] {
  const recommendations: string[] = [];
  
  const avgSuccessRate = campaigns.reduce((sum, c) => sum + (c.results.successful / Math.max(c.results.totalTargets, 1)), 0) / Math.max(campaigns.length, 1);
  
  if (avgSuccessRate > 0.5) {
    recommendations.push('High success rate indicates need for enhanced security awareness training');
  }
  
  const reportedRate = campaigns.reduce((sum, c) => sum + (c.results.reported / Math.max(c.results.totalTargets, 1)), 0) / Math.max(campaigns.length, 1);
  
  if (reportedRate < 0.3) {
    recommendations.push('Low reporting rate suggests need for better incident reporting education');
  }
  
  const phishingCampaigns = campaigns.filter(c => c.type === 'phishing');
  if (phishingCampaigns.length > 0) {
    const phishingSuccess = phishingCampaigns.reduce((sum, c) => sum + c.results.successful, 0);
    if (phishingSuccess > 0) {
      recommendations.push('Consider implementing advanced email filtering and authentication');
    }
  }
  
  recommendations.push('Conduct regular follow-up assessments to measure improvement');
  recommendations.push('Update training materials based on latest threat intelligence');
  
  return recommendations;
}
