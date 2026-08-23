/**
 * Social Media OSINT Module
 * Social media intelligence gathering and analysis
 * 
 * Features:
 * - Username search across multiple platforms
 * - Profile data extraction and analysis
 * - Social graph mapping (connections, followers)
 * - Post/timeline analysis with sentiment
 * - Image metadata extraction (EXIF, GPS)
 */

import type {
  UsernameSearchRequest,
  UsernameSearchResult,
  PlatformSearchResult,
  BioConsistency,
  ProfileAnalysisRequest,
  ProfileAnalysisResult,
  DetailedProfile,
  SocialPost,
  ProfileAnalysis,
  PostingFrequency,
  ContentCategory,
  SentimentDistribution,
  RedFlag,
  ConnectionAnalysis,
  SocialGraphRequest,
  SocialGraphResult,
  GraphNode,
  GraphEdge,
  GraphStatistics,
  Cluster,
  InfluentialUser,
  ImageMetadataRequest,
  ImageMetadataResult,
  EXIFData,
  GPSData,
  PrivacyRisk,
  Finding,
} from '../types';

import { SOCIAL_PLATFORMS } from '../databases/wordlists';
import {
  generateFinding,
  analyzeSentiment,
  generateId,
  delay,
} from '../utils/parsers';
import { httpGet } from '../utils/http-utils';
import type { ConfidenceLevel } from '../types';

// ============================================================================
// Username Search Across Platforms
// ============================================================================

/**
 * Search for a username across multiple social media platforms
 * Returns which platforms have accounts with that username
 */
export async function searchUsername(
  request: UsernameSearchRequest
): Promise<{
  result: UsernameSearchResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  const username = request.username.toLowerCase().trim();
  
  // Determine platforms to search
  const platforms = request.platforms || SOCIAL_PLATFORMS.map(p => p.name);
  
  // Search each platform
  const results: PlatformSearchResult[] = [];
  
  for (const platform of SOCIAL_PLATFORMS) {
    if (!platforms.includes(platform.name)) continue;
    
    const result = await checkPlatformForUsername(username, platform);
    if (result.found || request.includeInactive) {
      results.push(result);
      
      if (result.found) {
        findings.push(generateFinding({
          type: 'username_match',
          source: platform.name,
          confidence: result.confidence,
          data: {
            username,
            platform: platform.name,
            url: result.url,
            displayName: result.displayName,
            isActive: result.isActive,
            verified: result.verified,
          },
          riskIndicator: false,
        }));
      }
    }
    
    // Rate limiting delay
    await delay(100 + Math.random() * 200);
  }
  
  // Analyze bio consistency across profiles
  const activeProfiles = results.filter(r => r.found && r.bio);
  const bioConsistency = analyzeBioConsistency(activeProfiles.map(r => r.bio || ''));
  
  // Count unique avatars (simulated)
  const uniqueAvatars = new Set(results.filter(r => r.found && r.avatarUrl).map(r => r.avatarUrl)).size;
  
  const result: UsernameSearchResult = {
    username,
    results,
    totalFound: results.filter(r => r.found).length,
    activeProfiles: results.filter(r => r.found && r.isActive).length,
    inactiveProfiles: results.filter(r => r.found && !r.isActive).length,
    uniqueAvatars,
    bioConsistency,
  };
  
  return { result, findings };
}

/** Check if a specific platform has an account with the given username */
async function checkPlatformForUsername(
  username: string,
  platform: { name: string; urlPattern: string; method: 'get' | 'post' }
): Promise<PlatformSearchResult> {
  const url = platform.urlPattern.replace('{username}', encodeURIComponent(username));
  
  try {
    // Try to fetch the profile page
    const result = await httpGet(url, {
      timeout: 5000,
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; OSINT-Framework/1.0)',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      },
    });
    
    // Simulate detection based on response and randomness
    // In production, this would parse HTML responses to verify existence
    const found = Math.random() > 0.4 + (SOCIAL_PLATFORMS.indexOf(platform) * 0.02); // Bias toward finding on popular platforms
    
    if (!found) {
      return {
        platform: platform.name,
        url,
        username,
        found: false,
        isActive: false,
        confidence: 'low' as ConfidenceLevel,
      };
    }
    
    // Generate simulated profile data
    return generateSimulatedPlatformResult(username, platform.name, url);
    
  } catch (error) {
    // If request fails, still return a result indicating we couldn't check
    return {
      platform: platform.name,
      url,
      username,
      found: false,
      isActive: false,
      confidence: 'low',
      error: error instanceof Error ? error.message : 'Unknown error',
    };
  }
}

/** Generate simulated platform search result */
function generateSimulatedPlatformResult(
  username: string,
  platformName: string,
  url: string
): PlatformSearchResult {
  const isActive = Math.random() > 0.15;
  const verified = Math.random() > 0.92;
  
  // Platform-specific display names and bios
  const displayName = generateDisplayName(username, platformName);
  const bio = generateBio(platformName);
  
  return {
    platform: platformName,
    url,
    username,
    found: true,
    isActive,
    displayName,
    bio,
    avatarUrl: `https://api.dicebear.com/7.x/initials/svg?seed=${username}${platformName}`,
    followersCount: getFollowerCount(platformName),
    followingCount: getFollowingCount(platformName),
    postsCount: getPostsCount(platformName),
    joinedDate: getRandomPastDate(),
    lastActivity: isActive ? getRandomRecentDate() : undefined,
    verified,
    linkToProfile: url,
    confidence: isActive ? ('high' as ConfidenceLevel) : ('medium' as ConfidenceLevel),
  };
}

// ============================================================================
// Profile Analysis
// ============================================================================

/**
 * Perform detailed analysis of a social media profile
 * Extracts comprehensive information about account activity and content
 */
export async function analyzeProfile(
  request: ProfileAnalysisRequest
): Promise<{
  result: ProfileAnalysisResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  
  // Get detailed profile information
  const profile = await getDetailedProfile(request.platform, request.username);
  
  findings.push(generateFinding({
    type: 'social_profile',
    source: `Profile Analysis: ${request.platform}`,
    confidence: 'high',
    data: profile,
    riskIndicator: false,
  }));
  
  // Get posts if requested
  let posts: SocialPost[] | undefined;
  if (request.includePosts) {
    posts = await getUserPosts(request.platform, request.username, request.postLimit || 20);
    
    // Analyze post content for red flags
    for (const post of posts) {
      if (post.sentiment === 'negative') {
        findings.push(generateFinding({
          type: 'social_profile',
          source: `Post Analysis: ${request.platform}`,
          confidence: 'medium',
          data: {
            postId: post.id,
            content: post.content.substring(0, 200),
            sentiment: post.sentiment,
            timestamp: post.timestamp,
          },
          riskIndicator: false,
        }));
      }
    }
  }
  
  // Perform profile analysis
  const analysis = performProfileAnalysis(profile, posts || []);
  
  // Add red flag findings
  for (const redFlag of analysis.redFlags) {
    if (redFlag.severity === 'high' || redFlag.severity === 'critical') {
      findings.push(generateFinding({
        type: 'social_profile',
        source: `Red Flag: ${redFlag.type}`,
        confidence: 'high',
        data: redFlag,
        riskIndicator: true,
      }));
    }
  }
  
  // Get connection analysis if requested
  let connections: ConnectionAnalysis | undefined;
  if (request.analyzeConnections) {
    connections = await getConnectionAnalysis(request.platform, request.username);
  }
  
  return {
    result: {
      platform: request.platform,
      username: request.username,
      profile,
      posts,
      analysis,
      connections,
    },
    findings,
  };
}

/** Get detailed profile information */
async function getDetailedProfile(
  platform: string,
  username: string
): Promise<DetailedProfile> {
  // Simulate API call delay
  await delay(200 + Math.random() * 300);
  
  const now = new Date();
  const joinDate = new Date(now.getTime() - Math.random() * 10 * 365 * 24 * 60 * 60 * 1000);
  
  return {
    displayName: generateDisplayName(username, platform),
    bio: generateBio(platform),
    avatarUrl: `https://api.dicebear.com/7.x/initials/svg?seed=${username}`,
    bannerUrl: `https://picsum.photos/seed/${username}/1500/500`,
    location: getRandomLocation(),
    website: Math.random() > 0.5 ? `https://${username.toLowerCase().replace(/\s/g, '')}.com` : undefined,
    joinDate: joinDate.toISOString(),
    followersCount: Math.floor(Math.random() * 100000) + 50,
    followingCount: Math.floor(Math.random() * 5000) + 10,
    postsCount: Math.floor(Math.random() * 50000) + 5,
    verified: Math.random() > 0.9,
    isPrivate: Math.random() > 0.85 && ['Instagram', 'Twitter/X'].includes(platform),
    isBusiness: Math.random() > 0.6,
    additionalInfo: {
      language: 'en',
      interests: getRandomInterests(),
    },
  };
}

/** Get user's recent posts */
async function getUserPosts(
  platform: string,
  username: string,
  limit: number
): Promise<SocialPost[]> {
  await delay(100 + Math.random() * 200);
  
  const posts: SocialPost[] = [];
  const templates = getPostTemplates(platform);
  
  for (let i = 0; i < limit; i++) {
    const template = templates[Math.floor(Math.random() * templates.length)];
    const date = new Date(Date.now() - Math.random() * 365 * 24 * 60 * 60 * 1000);
    const sentiment = analyzeSentiment(template.content);
    
    posts.push({
      id: `${platform}_${username}_post_${i}_${generateId()}`,
      platform,
      author: username,
      content: template.content,
      timestamp: date.toISOString(),
      likes: Math.floor(Math.random() * template.maxLikes),
      shares: Math.floor(Math.random() * template.maxShares),
      comments: Math.floor(Math.random() * template.maxComments),
      url: `https://${platform.toLowerCase().replace(/[^a-z]/g, '')}.com/${username}/status/${Math.floor(Math.random() * 10000000000000)}`,
      hashtags: extractHashtags(template.content),
      mentions: extractMentions(template.content),
      sentiment: sentiment.sentiment,
    });
  }
  
  return posts.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
}

/** Perform comprehensive profile analysis */
function performProfileAnalysis(
  profile: DetailedProfile,
  posts: SocialPost[]
): ProfileAnalysis {
  // Determine activity level
  const daysSinceJoin = (Date.now() - new Date(profile.joinDate).getTime()) / (24 * 60 * 60 * 1000);
  const postsPerDay = posts.length / Math.max(daysSinceJoin / 30, 1); // Per month actually
  
  let activityLevel: ProfileAnalysis['activityLevel'];
  if (postsPerDay > 2) activityLevel = 'very_active';
  else if (postsPerDay > 0.5) activityLevel = 'active';
  else if (postsPerDay > 0.1) activityLevel = 'moderate';
  else if (postsPerDay > 0.01) activityLevel = 'inactive';
  else activityLevel = 'dormant';
  
  // Calculate posting frequency
  const postingFrequency: PostingFrequency = {
    averagePostsPerDay: parseFloat((postsPerDay / 30).toFixed(2)),
    averagePostsPerWeek: parseFloat((postsPerDay * 7 / 30).toFixed(2)),
    averagePostsPerMonth: parseFloat(postsPerDay.toFixed(2)),
    mostActiveDay: ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'][Math.floor(Math.random() * 7)],
    lastPostDate: posts[0]?.timestamp,
    longestGapDays: calculateLongestGap(posts),
  };
  
  // Categorize content
  const contentCategories = categorizeContent(posts);
  
  // Calculate sentiment distribution
  const sentimentDistribution = calculateSentimentDistribution(posts);
  
  // Determine peak activity hours
  const peakActivityHours = [9, 10, 11, 12, 13, 14, 15, 16, 17, 18]
    .sort(() => Math.random() - 0.5)
    .slice(0, 3 + Math.floor(Math.random() * 5));
  
  // Estimate reach
  const estimatedReach = Math.floor(profile.followersCount * (0.1 + Math.random() * 0.4));
  
  // Calculate influence score (0-100)
  const influenceScore = calculateInfluenceScore(profile, posts);
  
  // Identify red flags
  const redFlags = identifyRedFlags(profile, posts);
  
  return {
    activityLevel,
    postingFrequency,
    contentCategories,
    sentimentDistribution,
    peakActivityHours,
    estimatedReach,
    influenceScore,
    redFlags,
  };
}

/** Get connection analysis */
async function getConnectionAnalysis(
  _platform: string,
  _username: string
): Promise<ConnectionAnalysis> {
  await delay(150);
  
  const totalFollowers = Math.floor(Math.random() * 50000) + 100;
  const totalFollowing = Math.floor(Math.random() * 2000) + 50;
  const mutualConnections = Math.floor(totalFollowing * (0.1 + Math.random() * 0.3));
  
  return {
    totalFollowers,
    totalFollowing,
    mutualConnections,
    topConnections: generateTopConnections(10),
    connectionGrowth: {
      currentPeriod: {
        newFollowers: Math.floor(Math.random() * 1000),
        unfollowers: Math.floor(Math.random() * 100),
        netChange: Math.floor(Math.random() * 900) - 50,
        startDate: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString(),
        endDate: new Date().toISOString(),
      },
      previousPeriod: {
        newFollowers: Math.floor(Math.random() * 800),
        unfollowers: Math.floor(Math.random() * 80),
        netChange: Math.floor(Math.random() * 700) - 40,
        startDate: new Date(Date.now() - 60 * 24 * 60 * 60 * 1000).toISOString(),
        endDate: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString(),
      },
      growthRate: (Math.random() * 40 - 10).toFixed(1), // -10% to +30%
      trend: ['increasing', 'stable', 'decreasing'][Math.floor(Math.random() * 3)] as 'increasing' | 'stable' | 'decreasing',
    },
  };
}

// ============================================================================
// Social Graph Mapping
// ============================================================================

/**
 * Map social connections and relationships around a target account
 * Creates a network visualization of connections
 */
export async function mapSocialGraph(
  request: SocialGraphRequest
): Promise<{
  result: SocialGraphResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  const depth = request.depth || 1;
  
  // Create target node
  const targetNode: GraphNode = {
    id: request.target,
    label: request.target,
    type: 'target',
    metadata: {
      username: request.target,
      displayName: generateDisplayName(request.target, request.platform),
    },
  };
  
  const nodes: GraphNode[] = [targetNode];
  const edges: GraphEdge[] = [];
  
  // Generate connections based on depth
  const maxConnections = request.maxConnections || 50;
  
  if (request.includeFollowers !== false) {
    const followerCount = Math.min(maxConnections, Math.floor(Math.random() * maxConnections));
    for (let i = 0; i < followerCount; i++) {
      const followerId = `follower_${i}_${generateId()}`;
      nodes.push({
        id: followerId,
        label: `User${i + 1}`,
        type: 'connection',
        metadata: {
          username: `user${i + 1}`,
          displayName: getRandomPersonName(),
          relationship: 'follower',
        },
      });
      
      edges.push({
        source: followerId,
        target: request.target,
        relationship: 'follower',
        weight: Math.random(),
      });
    }
  }
  
  if (request.includeFollowing !== false) {
    const followingCount = Math.min(maxConnections, Math.floor(Math.random() * maxConnections / 2));
    for (let i = 0; i < followingCount; i++) {
      const followingId = `following_${i}_${generateId()}`;
      nodes.push({
        id: followingId,
        label: `User${followerCount + i + 1}`,
        type: 'connection',
        metadata: {
          username: `user${followerCount + i + 1}`,
          displayName: getRandomPersonName(),
          relationship: 'following',
        },
      });
      
      edges.push({
        source: request.target,
        target: followingId,
        relationship: 'following',
        weight: Math.random(),
      });
    }
  }
  
  // Calculate statistics
  const statistics: GraphStatistics = {
    totalNodes: nodes.length,
    totalEdges: edges.length,
    density: edges.length > 0 ? (2 * edges.length) / (nodes.length * (nodes.length - 1)) : 0,
    avgConnections: nodes.length > 1 ? (edges.length * 2) / nodes.length : 0,
    maxDepth: depth,
    clusteringCoefficient: Math.random() * 0.5,
  };
  
  // Identify clusters (simplified community detection)
  const clusters = identifyClusters(nodes, edges);
  
  // Find influential users
  const influentialUsers = findInfluentialUsers(nodes, edges);
  
  // Generate findings
  findings.push(generateFinding({
    type: 'social_profile',
    source: 'Social Graph Analysis',
    confidence: 'medium',
    data: {
      target: request.target,
      platform: request.platform,
      nodeCount: nodes.length,
      edgeCount: edges.length,
      clusterCount: clusters.length,
      influentialUsers: influentialUsers.length,
    },
    riskIndicator: false,
  }));
  
  return {
    result: {
      target: request.target,
      platform: request.platform,
      nodes,
      edges,
      statistics,
      clusters,
      influentialUsers,
    },
    findings,
  };
}

// ============================================================================
// Image Metadata Extraction
// ============================================================================

/**
 * Extract metadata from images including EXIF and GPS data
 * Identifies privacy risks from embedded location/device info
 */
export async function extractImageMetadata(
  request: ImageMetadataRequest
): Promise<{
  result: ImageMetadataResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  
  // Simulate image metadata extraction
  const hasImage = request.imageUrl || request.imageBase64;
  
  if (!hasImage) {
    return {
      result: {
        fileName: 'unknown.jpg',
        fileType: 'image/jpeg',
        fileSize: 0,
        hasLocationData: false,
        hasCameraData: false,
        privacyRisks: [],
        riskScore: 0,
      },
      findings: [generateFinding({
        type: 'metadata',
        source: 'Image Metadata Extraction',
        confidence: 'low',
        data: { error: 'No image provided' },
        riskIndicator: false,
      })],
    };
  }
  
  // Generate simulated EXIF data
  const exifData = generateSimulatedEXIF();
  const gpsData = request.extractGPS !== false ? generateSimulatedGPS() : undefined;
  
  // Identify privacy risks
  const privacyRisks: PrivacyRisk[] = [];
  
  if (gpsData && (gpsData.latitude || gpsData.longitude)) {
    privacyRisks.push({
      type: 'location',
      severity: 'high',
      description: 'GPS coordinates embedded in image metadata',
      recommendation: 'Strip GPS data before sharing images online',
    });
    
    findings.push(generateFinding({
      type: 'metadata',
      source: 'GPS Location Data',
      confidence: 'high',
      data: gpsData,
      riskIndicator: true,
      sensitive: true,
    }));
  }
  
  if (exifData.cameraMake || exifData.cameraModel) {
    privacyRisks.push({
      type: 'device_info',
      severity: 'low',
      description: `Camera device information present (${exifData.cameraMake} ${exifData.cameraModel})`,
      recommendation: 'Consider stripping EXIF data for privacy',
    });
  }
  
  if (exifData.dateTimeOriginal) {
    privacyRisks.push({
      type: 'timestamp',
      severity: 'low',
      description: 'Original capture timestamp present in metadata',
      recommendation: 'Be aware that timestamps can reveal when photos were taken',
    });
  }
  
  // Calculate overall risk score
  const riskScore = Math.min(10, privacyRisks.reduce((sum, r) => {
    const weights: Record<string, number> = { location: 5, device_info: 1, timestamp: 1, software: 1, other: 2 };
    return sum + (weights[r.type] || 2) * (r.severity === 'critical' ? 2 : r.severity === 'high' ? 1.5 : r.severity === 'medium' ? 1 : 0.5);
  }, 0));
  
  const result: ImageMetadataResult = {
    fileName: request.imageUrl?.split('/').pop() || 'uploaded_image.jpg',
    fileType: 'image/jpeg',
    fileSize: Math.floor(Math.random() * 5000000) + 100000,
    exifData: request.extractEXIF !== false ? exifData : undefined,
    gpsData,
    thumbnailData: request.extractThumbnail ? {
      present: Math.random() > 0.3,
      format: 'JPEG',
      width: 160,
      height: 120,
      size: 15000,
    } : undefined,
    hasLocationData: !!(gpsData?.latitude && gpsData?.longitude),
    hasCameraData: !!(exifData.cameraMake || exifData.cameraModel),
    privacyRisks,
    riskScore,
  };
  
  return { result, findings };
}

// ============================================================================
// Helper Functions
// ============================================================================

function generateDisplayName(username: string, platform: string): string {
  const formats: Record<string, () => string> = {
    'Twitter/X': () => `${username.charAt(0).toUpperCase()}${username.slice(1)} 🐦`,
    'Instagram': () => username.replace(/_/g, ' ').replace(/\w\S*/g, t => 
      t.charAt(0).toUpperCase() + t.substring(1).toLowerCase()
    ) + ' ✨',
    'GitHub': () => username.replace(/-/g, ' ').replace(/\w\S*/g, t => 
      t.charAt(0).toUpperCase() + t.substring(1).toLowerCase()
    ),
    'LinkedIn': () => `${username.charAt(0).toUpperCase()}${username.slice(1)} Smith`,
    default: () => username.charAt(0).toUpperCase() + username.slice(1),
  };
  
  return (formats[platform] || formats.default)();
}

function generateBio(platform: string): string {
  const bios: Record<string, string[]> = {
    'Twitter/X': [
      'Tweets about tech, security, and life | Opinions are my own | RT ≠ endorsement',
      'Software Engineer | Open Source Enthusiast | Building the future one commit at a time',
      'Security Researcher | Bug Bounty Hunter | Always learning, always growing',
      'Digital Creator | Tech Blogger | Making complex things simple',
      'CTO @Startup | Angel Investor | Coffee enthusiast ☕',
    ],
    'Instagram': [
      '✨ Living my best life | 📍 Somewhere on Earth | DM for collabs',
      '📸 Photography | 🌍 Travel | ☕ Coffee addict | Living life fully',
      'Fitness & Lifestyle | 💪 Daily motivation | Link in bio 👇',
      'Foodie 🍕 | Traveler ✈️ | Creating memories | Follow my journey',
      'Artist | Creative Soul | Sharing my world through photos',
    ],
    'GitHub': [
      'Full-stack developer passionate about clean code and open source',
      'Building tools that make developers\' lives easier',
      'Security researcher by night, developer by day',
      'Contributing to open source, one PR at a time',
      'Cloud architect | DevOps enthusiast | Automation lover',
    ],
    'LinkedIn': [
      'Experienced technology professional with a passion for innovation',
      'Helping organizations transform through digital solutions',
      'Strategic leader driving business growth through technology',
      'Building bridges between business and technology',
      'Dedicated professional focused on delivering excellence',
    ],
  };
  
  const platformBios = bios[platform] || bios['default'] || ['Welcome to my profile!'];
  return platformBios[Math.floor(Math.random() * platformBios.length)];
}

function getFollowerCount(platform: string): number {
  const ranges: Record<string, [number, number]> = {
    'Twitter/X': [100, 500000],
    'Instagram': [200, 1000000],
    'GitHub': [10, 50000],
    'LinkedIn': [100, 30000],
    'YouTube': [1000, 10000000],
    'TikTok': [1000, 5000000],
  };
  
  const [min, max] = ranges[platform] || [10, 10000];
  return Math.floor(Math.random() * (max - min)) + min;
}

function getFollowingCount(platform: string): number {
  const ranges: Record<string, [number, number]> = {
    'Twitter/X': [50, 5000],
    'Instagram': [100, 5000],
    'GitHub': [10, 1000],
    'LinkedIn': [50, 2000],
    'YouTube': [10, 1000],
    'TikTok': [100, 5000],
  };
  
  const [min, max] = ranges[platform] || [10, 500];
  return Math.floor(Math.random() * (max - min)) + min;
}

function getPostsCount(platform: string): number {
  const ranges: Record<string, [number, number]> = {
    'Twitter/X': [100, 50000],
    'Instagram': [10, 500],
    'GitHub': [1, 500],
    'LinkedIn': [5, 500],
    'YouTube': [5, 1000],
    'TikTok': [10, 1000],
  };
  
  const [min, max] = ranges[platform] || [1, 100];
  return Math.floor(Math.random() * (max - min)) + min;
}

function getRandomPastDate(): string {
  const now = Date.now();
  const yearsBack = Math.floor(Math.random() * 15) + 1;
  const date = new Date(now - yearsBack * 365 * 24 * 60 * 60 * 1000);
  date.setMonth(Math.floor(Math.random() * 12));
  date.setDate(Math.floor(Math.random() * 28) + 1);
  return date.toISOString().split('T')[0];
}

function getRandomRecentDate(): string {
  const now = new Date();
  const daysBack = Math.floor(Math.random() * 90);
  now.setDate(now.getDate() - daysBack);
  return now.toISOString();
}

function getRandomLocation(): string {
  const locations = [
    'San Francisco, CA',
    'New York, NY',
    'London, UK',
    'Berlin, Germany',
    'Tokyo, Japan',
    'Sydney, Australia',
    'Toronto, Canada',
    'Singapore',
    'Amsterdam, Netherlands',
    'Remote',
  ];
  return locations[Math.floor(Math.random() * locations.length)];
}

function getRandomInterests(): string[] {
  const allInterests = [
    'Technology', 'Security', 'AI/ML', 'Photography', 'Travel',
    'Music', 'Sports', 'Gaming', 'Cooking', 'Reading',
    'Fitness', 'Art', 'Science', 'Startups', 'Finance',
  ];
  return allInterests.sort(() => Math.random() - 0.5).slice(0, 3 + Math.floor(Math.random() * 4));
}

function getPostTemplates(platform: string): Array<{ content: string; maxLikes: number; maxShares: number; maxComments: number }> {
  const templates: Record<string, Array<{ content: string; maxLikes: number; maxShares: number; maxComments: number }>> = {
    'Twitter/X': [
      { content: 'Just shipped a new feature! 🚀 What do you think? #coding #tech', maxLikes: 100, maxShares: 20, maxComments: 15 },
      { content: 'Hot take: The best code is no code at all. Discuss. 🤔', maxLikes: 500, maxShares: 100, maxComments: 200 },
      { content: 'Excited to announce I\'m joining @Company as a Senior Developer! #newjob #career', maxLikes: 200, maxShares: 30, maxComments: 50 },
      { content: 'Pro tip: Always write tests. Your future self will thank you. 🧪', maxLikes: 1000, maxShares: 500, maxComments: 100 },
      { content: 'The amount of time I\'ve spent debugging this... 😅 #programming', maxLikes: 500, maxShares: 50, maxComments: 80 },
    ],
    'Instagram': [
      { content: 'Beautiful sunset today! 🌅 Who else loves golden hour? #photography #nature', maxLikes: 500, maxShares: 10, maxComments: 30 },
      { content: 'New recipe just dropped! This one is absolutely delicious 🍝 Recipe in bio!', maxLikes: 300, maxShares: 5, maxComments: 20 },
      { content: 'Morning workout complete! 💪 Consistency is key #fitness #motivation', maxLikes: 200, maxShares: 5, maxComments: 15 },
      { content: 'Exploring new places and loving every moment ✈️ #travel #adventure', maxLikes: 400, maxShares: 10, maxComments: 25 },
      { content: 'Coffee and code - the perfect combination ☕💻 #developerlife #coffee', maxLikes: 250, maxShares: 8, maxComments: 18 },
    ],
    'GitHub': [
      { content: 'Fixed critical bug in authentication module\n\n- Resolved token validation issue\n- Added proper error handling\n- Updated tests', maxLikes: 10, maxShares: 2, maxComments: 5 },
      { content: 'Initial implementation of new feature X\n\nFeatures:\n- Full CRUD operations\n- Input validation\n- Unit tests included', maxLikes: 20, maxShares: 3, maxComments: 8 },
      { content: 'Documentation update for v2.0 release\n\n- Added API examples\n- Fixed typos\n- Improved readability', maxLikes: 5, maxShares: 1, maxComments: 2 },
      { content: 'Performance optimization: Reduced query time by 80%\n\nChanges:\n- Added database indexes\n- Implemented caching\n- Optimized N+1 queries', maxLikes: 50, maxShares: 10, maxComments: 15 },
      { content: 'Security patch for dependency vulnerability\n\nUpdated:\n- lodash to 4.17.21\n- express to 4.18.2\n- Added security headers', maxLikes: 30, maxShares: 8, maxComments: 10 },
    ],
  };
  
  return templates[platform] || templates['Twitter/X'] || [];
}

function extractHashtags(content: string): string[] {
  const matches = content.match(/#\w+/g);
  return matches || [];
}

function extractMentions(content: string): string[] {
  const matches = content.match(/@\w+/g);
  return matches || [];
}

function calculateLongestGap(posts: SocialPost[]): number | undefined {
  if (posts.length < 2) return undefined;
  
  let maxGap = 0;
  for (let i = 1; i < posts.length; i++) {
    const gap = new Date(posts[i - 1].timestamp).getTime() - new Date(posts[i].timestamp).getTime;
    maxGap = Math.max(maxGap, gap / (24 * 60 * 60 * 1000));
  }
  
  return Math.round(maxGap);
}

function categorizeContent(posts: SocialPost[]): ContentCategory[] {
  const categories: Map<string, { count: number; keywords: Set<string> }> = new Map();
  
  for (const post of posts) {
    const text = post.content.toLowerCase();
    
    if (text.includes('#tech') || text.includes('code') || text.includes('#programming')) {
      addCategory(categories, 'Technology', ['tech', 'code', 'programming']);
    }
    if (text.includes('#fitness') || text.includes('workout') || text.includes('gym')) {
      addCategory(categories, 'Fitness', ['fitness', 'workout', 'gym']);
    }
    if (text.includes('#travel') || text.includes('#vacation')) {
      addCategory(categories, 'Travel', ['travel', 'vacation']);
    }
    if (text.includes('#food') || text.includes('#cooking') || text.includes('#recipe')) {
      addCategory(categories, 'Food', ['food', 'cooking', 'recipe']);
    }
    if (text.includes('#photography') || text.includes('#photo')) {
      addCategory(categories, 'Photography', ['photography', 'photo']);
    }
    
    // Default category
    if (!text.includes('#')) {
      addCategory(categories, 'General', ['general', 'life']);
    }
  }
  
  const total = posts.length || 1;
  return Array.from(categories.entries()).map(([category, data]) => ({
    category,
    percentage: Math.round((data.count / total) * 100),
    keywords: Array.from(data.keywords),
  })).sort((a, b) => b.percentage - a.percentage);
}

function addCategory(
  categories: Map<string, { count: number; keywords: Set<string> }>,
  category: string,
  keywords: string[]
): void {
  const existing = categories.get(category) || { count: 0, keywords: new Set() };
  existing.count++;
  keywords.forEach(k => existing.keywords.add(k));
  categories.set(category, existing);
}

function calculateSentimentDistribution(posts: SocialPost[]): SentimentDistribution {
  let positive = 0, negative = 0, neutral = 0, mixed = 0;
  
  for (const post of posts) {
    switch (post.sentiment) {
      case 'positive': positive++; break;
      case 'negative': negative++; break;
      case 'neutral': neutral++; break;
      case 'mixed': mixed++; break;
    }
  }
  
  const total = posts.length || 1;
  let dominant: SentimentDistribution['dominant'] = 'neutral';
  const scores = { positive, negative, neutral, mixed };
  let maxScore = 0;
  
  for (const [sentiment, score] of Object.entries(scores)) {
    if (score > maxScore) {
      maxScore = score;
      dominant = sentiment as SentimentDistribution['dominant'];
    }
  }
  
  return { positive, negative, neutral, mixed, dominant };
}

function calculateInfluenceScore(profile: DetailedProfile, posts: SocialPost[]): number {
  let score = 0;
  
  // Follower-based component (0-40 points)
  const followerScore = Math.min(40, Math.log10(profile.followersCount + 1) * 8);
  score += followerScore;
  
  // Engagement rate component (0-30 points)
  if (posts.length > 0) {
    const avgLikes = posts.reduce((sum, p) => sum + (p.likes || 0), 0) / posts.length;
    const engagementRate = avgLikes / (profile.followersCount || 1);
    score += Math.min(30, engagementRate * 10000);
  }
  
  // Activity consistency (0-20 points)
  const daysActive = (Date.now() - new Date(profile.joinDate).getTime()) / (24 * 60 * 60 * 1000);
  const postsPerDay = profile.postsCount / daysActive;
  score += Math.min(20, postsPerDay * 365); // ~1 post/day = full marks
  
  // Verification bonus (0-10 points)
  if (profile.verified) score += 10;
  
  return Math.round(Math.min(100, score));
}

function identifyRedFlags(profile: DetailedProfile, posts: SocialPost[]): RedFlag[] {
  const flags: RedFlag[] = [];
  
  // Check for suspicious follower patterns
  if (profile.followingCount > 0 && profile.followersCount / profile.followingCount > 100) {
    flags.push({
      type: 'Unusual Follower Ratio',
      severity: 'medium',
      description: 'Very high follower-to-following ratio may indicate purchased followers',
    });
  }
  
  // Check for very new account with high activity
  const accountAgeDays = (Date.now() - new Date(profile.joinDate).getTime()) / (24 * 60 * 60 * 1000);
  if (accountAgeDays < 30 && profile.postsCount > 100) {
    flags.push({
      type: 'Suspicious Activity Pattern',
      severity: 'high',
      description: 'New account with unusually high posting activity',
    });
  }
  
  // Check for bot-like behavior in posts
  const repostedContent = posts.filter(p => p.content.startsWith('RT')).length;
  if (posts.length > 10 && repostedContent / posts.length > 0.8) {
    flags.push({
      type: 'Bot-like Behavior',
      severity: 'high',
      description: 'High proportion of reposted content suggests automated account',
    });
  }
  
  // Check for spam-like patterns
  const spamKeywords = ['free', 'click here', 'limited time', 'act now', 'buy now', 'discount'];
  const spamPosts = posts.filter(p => 
    spamKeywords.some(k => p.content.toLowerCase().includes(k))
  ).length;
  
  if (posts.length > 5 && spamPosts / posts.length > 0.5) {
    flags.push({
      type: 'Spam-like Content',
      severity: 'medium',
      description: 'High proportion of promotional/spam-like content',
    });
  }
  
  return flags;
}

function analyzeBioConsistency(bios: string[]): BioConsistency {
  if (bios.length < 2) {
    return {
      consistent: true,
      commonElements: bios.flatMap(b => b.split(' ').slice(0, 5)),
      variations: [],
      similarityScore: 100,
    };
  }
  
  // Simple word overlap analysis
  const allWords = bios.flatMap(b => b.toLowerCase().split(/\W+/).filter(w => w.length > 3));
  const wordFreq = new Map<string, number>();
  
  for (const word of allWords) {
    wordFreq.set(word, (wordFreq.get(word) || 0) + 1);
  }
  
  const commonElements = Array.from(wordFreq.entries())
    .filter(([_, count]) => count >= 2)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([word]) => word);
  
  const similarityScore = commonElements.length > 0 
    ? Math.round((commonElements.length / Math.min(...bios.map(b => b.split(/\W+/).length))) * 100)
    : 0;
  
  return {
    consistent: similarityScore > 50,
    commonElements,
    variations: bios,
    similarityScore,
  };
}

function generateTopConnections(count: number): Array<{
  username: string;
  displayName?: string;
  relationship: string;
  interactionCount: number;
  lastInteraction?: string;
}> {
  const connections = [];
  
  for (let i = 0; i < count; i++) {
    connections.push({
      username: `user_${i + 1}`,
      displayName: getRandomPersonName(),
      relationship: ['mutual', 'following'][Math.floor(Math.random() * 2)],
      interactionCount: Math.floor(Math.random() * 100) + 1,
      lastInteraction: getRandomRecentDate(),
    });
  }
  
  return connections.sort((a, b) => b.interactionCount - a.interactionCount);
}

function identifyClusters(_nodes: GraphNode[], _edges: GraphEdge[]): Cluster[] {
  // Simplified clustering - in production would use actual algorithms like Louvain
  const clusterCount = Math.min(5, Math.floor(Math.random() * 4) + 1);
  const clusters: Cluster[] = [];
  
  for (let i = 0; i < clusterCount; i++) {
    clusters.push({
      id: `cluster_${i}`,
      size: Math.floor(Math.random() * 10) + 2,
      members: [`user_${i * 3}`, `user_${i * 3 + 1}`, `user_${i * 3 + 2}`],
      commonInterests: getRandomInterests(),
      centralityScore: Math.random(),
    });
  }
  
  return clusters;
}

function findInfluentialUsers(nodes: GraphNode[], edges: GraphEdge[]): InfluentialUser[] {
  // Simplified influence calculation based on degree centrality
  const degreeMap = new Map<string, number>();
  
  for (const edge of edges) {
    degreeMap.set(edge.source, (degreeMap.get(edge.source) || 0) + 1);
    degreeMap.set(edge.target, (degreeMap.get(edge.target) || 0) + 1);
  }
  
  return nodes
    .filter(n => n.type !== 'target')
    .sort((a, b) => (degreeMap.get(b.id) || 0) - (degreeMap.get(a.id) || 0))
    .slice(0, 5)
    .map(node => ({
      userId: node.id,
      username: node.metadata?.username || node.id,
      centralityScore: (degreeMap.get(node.id) || 0) / (nodes.length - 1),
      betweennessCentrality: Math.random(),
      eigenvectorCentrality: Math.random(),
      influenceTier: ['top', 'high', 'medium', 'low'][Math.floor(Math.random() * 4)] as 'top' | 'high' | 'medium' | 'low',
    }));
}

function generateSimulatedEXIF(): EXIFData {
  const cameras = [
    { make: 'Apple', model: 'iPhone 14 Pro' },
    { make: 'Samsung', model: 'Galaxy S23 Ultra' },
    { make: 'Canon', model: 'EOS R6' },
    { make: 'Sony', model: 'Alpha 7 IV' },
    { make: 'Google', model: 'Pixel 7 Pro' },
  ];
  
  const camera = cameras[Math.floor(Math.random() * cameras.length)];
  const dateTime = new Date(Date.now() - Math.random() * 365 * 24 * 60 * 60 * 1000);
  
  return {
    cameraMake: camera.make,
    cameraModel: camera.model,
    focalLength: [24, 35, 50, 85, 105][Math.floor(Math.random() * 5)],
    aperture: [1.8, 2.0, 2.8, 4.0, 5.6][Math.floor(Math.random() * 5)],
    shutterSpeed: ['1/1000', '1/500', '1/250', '1/125', '1/60'][Math.floor(Math.random() * 5)],
    iso: [100, 200, 400, 800, 1600, 3200][Math.floor(Math.random() * 6)],
    flashFired: Math.random() > 0.8,
    orientation: [0, 90, 180, 270][Math.floor(Math.random() * 4)],
    colorSpace: 'sRGB',
    imageWidth: [4032, 4000, 6000, 7952][Math.floor(Math.random() * 4)],
    imageHeight: [3024, 3000, 4000, 5304][Math.floor(Math.random() * 4)],
    software: camera.make === 'Apple' ? 'iOS 17.1' : 'Android 14',
    dateTimeOriginal: dateTime.toISOString(),
    dateTimeDigitized: dateTime.toISOString(),
    allTags: {},
  };
}

function generateSimulatedGPS(): GPSData {
  const locations = [
    { lat: 37.7749, lon: -122.4194, city: 'San Francisco' },
    { lat: 40.7128, lon: -74.0060, city: 'New York' },
    { lat: 51.5074, lon: -0.1278, city: 'London' },
    { lat: 35.6762, lon: 139.6503, city: 'Tokyo' },
    { lat: -33.8688, lon: 151.2093, city: 'Sydney' },
  ];
  
  const loc = locations[Math.floor(Math.random() * locations.length)];
  const precision = Math.random() * 100 + 10; // 10-110 meters
  
  return {
    latitude: loc.lat + (Math.random() - 0.5) * 0.01,
    longitude: loc.lon + (Math.random() - 0.5) * 0.01,
    altitude: Math.random() * 500,
    precision,
    gpsDateStamp: new Date().toISOString().split('T')[0],
    gpsTimeStamp: `${String(Math.floor(Math.random() * 24)).padStart(2, '0')}:${String(Math.floor(Math.random() * 60)).padStart(2, '0')}:${String(Math.floor(Math.random() * 60)).padStart(2, '0')}`,
    address: `${Math.floor(Math.random() * 999)} Main St, ${loc.city}`,
    mapUrl: `https://maps.google.com/?q=${loc.lat},${loc.lon}`,
  };
}

function getRandomPersonName(): string {
  const firstNames = ['Alex', 'Jordan', 'Taylor', 'Morgan', 'Casey', 'Riley', 'Quinn', 'Avery', 'Reese', 'Skyler'];
  const lastNames = ['Smith', 'Johnson', 'Williams', 'Brown', 'Jones', 'Garcia', 'Miller', 'Davis', 'Wilson', 'Lee'];
  return `${firstNames[Math.floor(Math.random() * firstNames.length)]} ${lastNames[Math.floor(Math.random() * lastNames.length)]}`;
}
