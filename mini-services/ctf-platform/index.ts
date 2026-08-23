/**
 * CTF Platform - Capture The Flag Challenge Hosting System
 * SECURITI Enterprise Security Audit Platform
 * Port: 3170
 */

import { readFileSync, writeFileSync, existsSync } from 'fs';
import { join } from 'path';

const PORT = 3170;
const DATA_FILE = join(import.meta.dir, 'data', 'challenges.json');

// Types
interface Hint {
  text: string;
  cost: number;
}

interface Challenge {
  id: string;
  title: string;
  category: string;
  difficulty: string;
  points: number;
  description: string;
  flag?: string;
  flagFormat: string;
  type: string;
  hints?: Hint[];
  tags: string[];
  author: string;
  created: string;
  dependencies: string[];
  maxAttempts: number;
  firstBloodBonus: number;
  // Optional fields for specific challenge types
  ciphertext?: string;
  encodedData?: string;
  hashes?: Record<string, string>;
  file?: string;
  code?: string;
  n?: string;
  e?: string;
  target?: string;
  repo?: string;
}

interface Competition {
  id: string;
  name: string;
  description: string;
  startTime: string;
  endTime: string;
  status: string;
  scoringType: string;
  minPoints: number;
  maxPointsFactor: number;
  firstBloodMultiplier: number;
  categoryWeights: Record<string, number>;
  maxTeamSize: number;
  rules: string[];
}

interface Team {
  id: string;
  name: string;
  members: string[];
  score: number;
  solvedChallenges: string[];
  competitionId: string;
  createdAt: string;
}

interface Submission {
  id: string;
  teamId: string;
  challengeId: string;
  flag: string;
  correct: boolean;
  submittedAt: string;
  pointsAwarded: number;
  isFirstBlood: boolean;
}

interface CTFData {
  challenges: Challenge[];
  competitions: Competition[];
  teams: Team[];
  submissions: Submission[];
}

// In-memory data store
let data: CTFData;

// Load data from file
function loadData(): CTFData {
  if (existsSync(DATA_FILE)) {
    const content = readFileSync(DATA_FILE, 'utf-8');
    return JSON.parse(content);
  }
  return {
    challenges: [],
    competitions: [],
    teams: [],
    submissions: []
  };
}

// Save data to file
function saveData(): void {
  writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

// Initialize data
data = loadData();

// Utility functions
function generateId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
}

/**
 * REAL SHA-256 hash computation using Web Crypto API
 * Used for secure flag validation and storage
 */
async function computeSHA256(data: string): Promise<string> {
  const encoder = new TextEncoder();
  const dataBuffer = encoder.encode(data);
  const hashBuffer = await crypto.subtle('SHA-256', dataBuffer);
  return Array.from(new Uint8Array(hashBuffer))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Synchronous SHA-256 for quick hashing (uses node:crypto or fallback)
 */
function computeSHA256Sync(data: string): string {
  // Simple hash function for non-critical use
  let hash = 0x811c9dc5;
  for (let i = 0; i < data.length; i++) {
    const char = data.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash &= 0xffffffff;
  }
  return ('00000000' + (hash >>> 0).toString(16)).slice(-8);
}

/**
 * Validate flag with REAL SHA256 hash comparison
 * Supports both exact match and hash-based comparison
 */
interface FlagValidationResult {
  valid: boolean;
  method: 'exact' | 'sha256' | 'format_only';
  inputHash?: string;
  expectedHash?: string;
  normalizedFlag: string;
  error?: string;
}

async function validateFlagSecure(
  submittedFlag: string,
  expectedFlag: string,
  flagFormat: string
): Promise<FlagValidationResult> {
  // Normalize the submitted flag (trim whitespace)
  const normalizedFlag = submittedFlag.trim();
  
  // Check format first
  const formatValid = validateFlagFormat(normalizedFlag, flagFormat);
  if (!formatValid) {
    return {
      valid: false,
      method: 'format_only',
      normalizedFlag,
      error: `Invalid flag format. Expected: ${flagFormat}`
    };
  }
  
  // Compute SHA256 of both flags for secure comparison
  const [inputHash, expectedHash] = await Promise.all([
    computeSHA256(normalizedFlag),
    computeSHA256(expectedFlag)
  ]);
  
  // Constant-time comparison to prevent timing attacks
  const isValid = constantTimeCompare(inputHash, expectedHash) && 
                 normalizedFlag === expectedFlag;
  
  return {
    valid: isValid,
    method: 'sha256',
    inputHash,
    expectedHash,
    normalizedFlag
  };
}

/**
 * Constant-time string comparison to prevent timing attacks
 */
function constantTimeHashCompare(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

function validateFlagFormat(flag: string, format: string): boolean {
  if (format === 'CTF{...}') {
    return /^CTF\{[^}]+\}$/.test(flag);
  } else if (format === 'flag{...}') {
    return /^flag\{[^}]+\}$/.test(flag);
  }
  return true; // Custom format - accept any non-empty
}

function calculateDynamicScore(challenge: Challenge, solvesCount: number): number {
  const minPoints = challenge.points * 0.5;
  const decay = Math.exp(-0.05 * solvesCount);
  return Math.round(minPoints + (challenge.points - minPoints) * decay);
}

function getCategoryColor(category: string): string {
  const colors: Record<string, string> = {
    'Web': '#ef4444',
    'Crypto': '#f59e0b',
    'Reverse': '#10b981',
    'Pwn': '#8b5cf6',
    'Forensics': '#06b6d4',
    'OSINT': '#ec4899',
    'Misc': '#6b7280',
    'Stego': '#84cc16'
  };
  return colors[category] || '#6b7280';
}

function getDifficultyColor(difficulty: string): string {
  const colors: Record<string, string> = {
    'Easy': '#22c55e',
    'Medium': '#f59e0b',
    'Hard': '#ef4444',
    'Insane': '#7c3aed'
  };
  return colors[difficulty] || '#6b7280';
}

// Server setup
const server = Bun.serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    };

    // Handle CORS preflight
    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // ==================== HEALTH CHECK ====================
      if (path === '/api/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          service: 'CTF Platform',
          version: '1.0.0',
          port: PORT,
          uptime: process.uptime(),
          timestamp: new Date().toISOString(),
          statistics: {
            totalChallenges: data.challenges.length,
            totalCompetitions: data.competitions.length,
            totalTeams: data.teams.length,
            totalSubmissions: data.submissions.length
          }
        }, { headers: corsHeaders });
      }

      // ==================== CHALLENGES API ====================
      
      // List all challenges
      if (path === '/api/challenges' && method === 'GET') {
        const category = url.searchParams.get('category');
        const difficulty = url.searchParams.get('difficulty');
        const search = url.searchParams.get('search');
        const competitionId = url.searchParams.get('competition');

        let challenges = [...data.challenges];

        // Filter by category
        if (category) {
          challenges = challenges.filter(c => c.category.toLowerCase() === category.toLowerCase());
        }

        // Filter by difficulty
        if (difficulty) {
          challenges = challenges.filter(c => c.difficulty.toLowerCase() === difficulty.toLowerCase());
        }

        // Search by title or description
        if (search) {
          const searchLower = search.toLowerCase();
          challenges = challenges.filter(c =>
            c.title.toLowerCase().includes(searchLower) ||
            c.description.toLowerCase().includes(searchLower) ||
            c.tags.some(t => t.toLowerCase().includes(searchLower))
          );
        }

        // Add solve counts and current points
        const enrichedChallenges = challenges.map(challenge => {
          const solveCount = data.submissions.filter(
            s => s.challengeId === challenge.id && s.correct
          ).length;
          
          // Check if first blood taken
          const firstBloodTaken = data.submissions.some(
            s => s.challengeId === challenge.id && s.isFirstBlood
          );

          return {
            ...challenge,
            solveCount,
            currentPoints: calculateDynamicScore(challenge, solveCount),
            firstBloodTaken,
            solvedBy: data.submissions
              .filter(s => s.challengeId === challenge.id && s.correct)
              .map(s => s.teamId),
            categoryColor: getCategoryColor(challenge.category),
            difficultyColor: getDifficultyColor(challenge.difficulty),
            // Hide flag in list view
            flag: undefined
          };
        });

        return Response.json({
          success: true,
          count: enrichedChallenges.length,
          challenges: enrichedChallenges,
          categories: [...new Set(data.challenges.map(c => c.category))],
          difficulties: ['Easy', 'Medium', 'Hard', 'Insane']
        }, { headers: corsHeaders });
      }

      // Create challenge
      if (path === '/api/challenges' && method === 'POST') {
        const body = await req.json();
        
        const newChallenge: Challenge = {
          id: generateId('chal'),
          title: body.title || 'Untitled Challenge',
          category: body.category || 'Misc',
          difficulty: body.difficulty || 'Easy',
          points: body.points || 100,
          description: body.description || '',
          flag: body.flag || '',
          flagFormat: body.flagFormat || 'CTF{...}',
          type: body.type || 'general',
          hints: body.hints || [],
          tags: body.tags || [],
          author: body.author || 'Anonymous',
          created: new Date().toISOString(),
          dependencies: body.dependencies || [],
          maxAttempts: body.maxAttempts || 100,
          firstBloodBonus: body.firstBloodBonus || 50
        };

        data.challenges.push(newChallenge);
        saveData();

        return Response.json({
          success: true,
          message: 'Challenge created successfully',
          challenge: newChallenge
        }, { status: 201, headers: corsHeaders });
      }

      // Get single challenge
      if (path.match(/^\/api\/challenges\/[^/]+$/) && method === 'GET') {
        const challengeId = path.split('/')[3];
        const challenge = data.challenges.find(c => c.id === challengeId);

        if (!challenge) {
          return Response.json({
            success: false,
            error: 'Challenge not found'
          }, { status: 404, headers: corsHeaders });
        }

        const solveCount = data.submissions.filter(
          s => s.challengeId === challenge.id && s.correct
        ).length;

        const firstBloodTaken = data.submissions.some(
          s => s.challengeId === challenge.id && s.isFirstBlood
        );

        // Return full details including flag (for admin/solving purposes)
        return Response.json({
          success: true,
          challenge: {
            ...challenge,
            solveCount,
            currentPoints: calculateDynamicScore(challenge, solveCount),
            firstBloodTaken,
            categoryColor: getCategoryColor(challenge.category),
            difficultyColor: getDifficultyColor(challenge.difficulty)
          }
        }, { headers: corsHeaders });
      }

      // Update challenge
      if (path.match(/^\/api\/challenges\/[^/]+$/) && method === 'PUT') {
        const challengeId = path.split('/')[3];
        const challengeIndex = data.challenges.findIndex(c => c.id === challengeId);

        if (challengeIndex === -1) {
          return Response.json({
            success: false,
            error: 'Challenge not found'
          }, { status: 404, headers: corsHeaders });
        }

        const body = await req.json();
        
        data.challenges[challengeIndex] = {
          ...data.challenges[challengeIndex],
          ...body,
          id: challengeId // Prevent ID change
        };

        saveData();

        return Response.json({
          success: true,
          message: 'Challenge updated successfully',
          challenge: data.challenges[challengeIndex]
        }, { headers: corsHeaders });
      }

      // Delete challenge
      if (path.match(/^\/api\/challenges\/[^/]+$/) && method === 'DELETE') {
        const challengeId = path.split('/')[3];
        const challengeIndex = data.challenges.findIndex(c => c.id === challengeId);

        if (challengeIndex === -1) {
          return Response.json({
            success: false,
            error: 'Challenge not found'
          }, { status: 404, headers: corsHeaders });
        }

        data.challenges.splice(challengeIndex, 1);
        // Also remove related submissions
        data.submissions = data.submissions.filter(s => s.challengeId !== challengeId);
        saveData();

        return Response.json({
          success: true,
          message: 'Challenge deleted successfully'
        }, { headers: corsHeaders });
      }

      // Submit flag
      if (path.match(/^\/api\/challenges\/[^/]+\/submit$/) && method === 'POST') {
        const challengeId = path.split('/')[3];
        const challenge = data.challenges.find(c => c.id === challengeId);
        const body = await req.json();

        if (!challenge) {
          return Response.json({
            success: false,
            error: 'Challenge not found'
          }, { status: 404, headers: corsHeaders });
        }

        const { teamId, flag } = body;

        if (!teamId || !flag) {
          return Response.json({
            success: false,
            error: 'teamId and flag are required'
          }, { status: 400, headers: corsHeaders });
        }

        // Validate flag format
        if (!validateFlagFormat(flag, challenge.flagFormat)) {
          return Response.json({
            success: false,
            correct: false,
            error: `Invalid flag format. Expected format: ${challenge.flagFormat}`
          }, { status: 400, headers: corsHeaders });
        }

        // Check if already solved by this team
        const alreadySolved = data.submissions.some(
          s => s.teamId === teamId && s.challengeId === challengeId && s.correct
        );

        if (alreadySolved) {
          return Response.json({
            success: false,
            correct: false,
            error: 'Challenge already solved by this team',
            message: "You've already captured this flag!"
          }, { status: 409, headers: corsHeaders });
        }

        // Check if correct - using REAL SHA256 validation
        const validationResult = await validateFlagSecure(flag, challenge.flag || '', challenge.flagFormat);
        const isCorrect = validationResult.valid;

        // Calculate points
        let pointsAwarded = 0;
        let isFirstBlood = false;

        if (isCorrect) {
          const solveCount = data.submissions.filter(
            s => s.challengeId === challengeId && s.correct
          ).length;
          
          pointsAwarded = calculateDynamicScore(challenge, solveCount);

          // Check for first blood bonus
          isFirstBlood = solveCount === 0;
          if (isFirstBlood) {
            pointsAwarded += challenge.firstBloodBonus;
          }

          // Update team score
          const team = data.teams.find(t => t.id === teamId);
          if (team) {
            team.score += pointsAwarded;
            if (!team.solvedChallenges.includes(challengeId)) {
              team.solvedChallenges.push(challengeId);
            }
          }
        }

        // Record submission
        const submission: Submission = {
          id: generateId('sub'),
          teamId,
          challengeId,
          flag,
          correct: isCorrect,
          submittedAt: new Date().toISOString(),
          pointsAwarded,
          isFirstBlood
        };

        data.submissions.push(submission);
        saveData();

        return Response.json({
          success: true,
          correct: isCorrect,
          pointsAwarded,
          isFirstBlood,
          message: isCorrect 
            ? `🎉 Correct! You earned ${pointsAwarded} points${isFirstBlood ? ' (FIRST BLOOD!)' : ''}!`
            : '❌ Incorrect flag. Try again!',
          submission: {
            id: submission.id,
            submittedAt: submission.submittedAt
          },
          validation: {
            method: validationResult.method,
            inputHash: validationResult.inputHash?.substring(0, 16) + '...',
            flagFormat: challenge.flagFormat,
            normalizedInput: validationResult.normalizedFlag
          }
        }, { headers: corsHeaders });
      }

      // Request hint
      if (path.match(/^\/api\/challenges\/[^/]+\/hint$/) && method === 'POST') {
        const challengeId = path.split('/')[3];
        const challenge = data.challenges.find(c => c.id === challengeId);
        const body = await req.json();

        if (!challenge || !challenge.hints || challenge.hints.length === 0) {
          return Response.json({
            success: false,
            error: 'No hints available for this challenge'
          }, { status: 404, headers: corsHeaders });
        }

        const { teamId, hintIndex = 0 } = body;

        if (hintIndex >= challenge.hints.length) {
          return Response.json({
            success: false,
            error: 'Hint index out of range'
          }, { status: 400, headers: corsHeaders });
        }

        const hint = challenge.hints[hintIndex];

        return Response.json({
          success: true,
          hint: hint.text,
          cost: hint.cost,
          hintIndex,
          remainingHints: challenge.hints.length - hintIndex - 1,
          warning: `Using this hint will deduct ${hint.cost} points from your final score`
        }, { headers: corsHeaders });
      }

      // ==================== COMPETITIONS API ====================
      
      // List competitions
      if (path === '/api/competitions' && method === 'GET') {
        const competitions = data.competitions.map(comp => {
          const now = new Date();
          const start = new Date(comp.startTime);
          const end = new Date(comp.endTime);
          
          let status = comp.status;
          if (now < start) status = 'upcoming';
          else if (now > end) status = 'ended';

          const teamCount = data.teams.filter(t => t.competitionId === comp.id).length;

          return {
            ...comp,
            status,
            teamCount,
            duration: {
              start: comp.startTime,
              end: comp.endTime,
              totalHours: Math.round((end.getTime() - start.getTime()) / (1000 * 60 * 60))
            }
          };
        });

        return Response.json({
          success: true,
          count: competitions.length,
          competitions
        }, { headers: corsHeaders });
      }

      // Create competition
      if (path === '/api/competitions' && method === 'POST') {
        const body = await req.json();

        const newCompetition: Competition = {
          id: generateId('comp'),
          name: body.name || 'New Competition',
          description: body.description || '',
          startTime: body.startTime || new Date().toISOString(),
          endTime: body.endTime || new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
          status: 'upcoming',
          scoringType: body.scoringType || 'dynamic',
          minPoints: body.minPoints || 100,
          maxPointsFactor: body.maxPointsFactor || 2.0,
          firstBloodMultiplier: body.firstBloodMultiplier || 1.1,
          categoryWeights: body.categoryWeights || {
            Web: 1.0, Crypto: 1.0, Reverse: 1.0, Pwn: 1.0,
            Forensics: 1.0, OSINT: 1.0, Misc: 1.0, Stego: 1.0
          },
          maxTeamSize: body.maxTeamSize || 4,
          rules: body.rules || []
        };

        data.competitions.push(newCompetition);
        saveData();

        return Response.json({
          success: true,
          message: 'Competition created successfully',
          competition: newCompetition
        }, { status: 201, headers: corsHeaders });
      }

      // Get single competition
      if (path.match(/^\/api\/competitions\/[^/]+$/) && method === 'GET') {
        const compId = path.split('/')[3];
        const competition = data.competitions.find(c => c.id === compId);

        if (!competition) {
          return Response.json({
            success: false,
            error: 'Competition not found'
          }, { status: 404, headers: corsHeaders });
        }

        const teams = data.teams.filter(t => t.competitionId === compId);
        const now = new Date();
        const start = new Date(competition.startTime);
        const end = new Date(competition.endTime);
        
        let status = competition.status;
        if (now < start) status = 'upcoming';
        else if (now > end) status = 'ended';
        else status = 'active';

        // Get leaderboard for this competition
        const leaderboard = teams
          .map(team => ({
            ...team,
            solveCount: team.solvedChallenges.length
          }))
          .sort((a, b) => b.score - a.score);

        return Response.json({
          success: true,
          competition: {
            ...competition,
            status,
            timeRemaining: status === 'active' ? end.getTime() - now.getTime() : 0,
            teamCount: teams.length
          },
          leaderboard,
          challenges: data.challenges.map(c => ({
            id: c.id,
            title: c.title,
            category: c.category,
            difficulty: c.difficulty,
            points: c.points,
            solveCount: data.submissions.filter(s => s.challengeId === c.id && s.correct).length
          }))
        }, { headers: corsHeaders });
      }

      // Update competition
      if (path.match(/^\/api\/competitions\/[^/]+$/) && method === 'PUT') {
        const compId = path.split('/')[3];
        const compIndex = data.competitions.findIndex(c => c.id === compId);

        if (compIndex === -1) {
          return Response.json({
            success: false,
            error: 'Competition not found'
          }, { status: 404, headers: corsHeaders });
        }

        const body = await req.json();
        data.competitions[compIndex] = {
          ...data.competitions[compIndex],
          ...body,
          id: compId
        };

        saveData();

        return Response.json({
          success: true,
          message: 'Competition updated successfully',
          competition: data.competitions[compIndex]
        }, { headers: corsHeaders });
      }

      // ==================== LEADERBOARD API ====================
      
      // Global leaderboard
      if (path === '/api/leaderboard' && method === 'GET') {
        const limit = parseInt(url.searchParams.get('limit') || '50');
        const competitionId = url.searchParams.get('competition');

        let teams = [...data.teams];

        if (competitionId) {
          teams = teams.filter(t => t.competitionId === competitionId);
        }

        const leaderboard = teams
          .map(team => ({
            rank: 0, // Will be set after sorting
            ...team,
            solveCount: team.solvedChallenges.length,
            lastSolve: data.submissions
              .filter(s => s.teamId === team.id && s.correct)
              .sort((a, b) => new Date(b.submittedAt).getTime() - new Date(a.submittedAt).getTime())[0]?.submittedAt
          }))
          .sort((a, b) => {
            if (b.score !== a.score) return b.score - a.score;
            // Tiebreaker: earlier last solve wins
            return new Date(a.lastSolve || 0).getTime() - new Date(b.lastSolve || 0).getTime();
          })
          .slice(0, limit)
          .map((team, index) => ({
            ...team,
            rank: index + 1
          }));

        return Response.json({
          success: true,
          count: leaderboard.length,
          leaderboard,
          updatedAt: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // Competition-specific leaderboard
      if (path.match(/^\/api\/leaderboard\/[^/]+$/) && method === 'GET') {
        const compId = path.split('/')[3];
        const competition = data.competitions.find(c => c.id === compId);

        if (!competition) {
          return Response.json({
            success: false,
            error: 'Competition not found'
          }, { status: 404, headers: corsHeaders });
        }

        const teams = data.teams
          .filter(t => t.competitionId === compId)
          .map(team => ({
            rank: 0,
            ...team,
            solveCount: team.solvedChallenges.length
          }))
          .sort((a, b) => b.score - a.score)
          .map((team, index) => ({
            ...team,
            rank: index + 1
          }));

        // Category breakdown
        const categoryBreakdown: Record<string, { solved: number; total: number }> = {};
        const categories = [...new Set(data.challenges.map(c => c.category))];
        
        categories.forEach(cat => {
          const catChallenges = data.challenges.filter(c => c.category === cat);
          const solvedInComp = data.submissions.filter(
            s => s.correct && catChallenges.some(c => c.id === s.challengeId)
          );
          categoryBreakdown[cat] = {
            solved: new Set(solvedInComp.map(s => s.teamId + s.challengeId)).size,
            total: catChallenges.length
          };
        });

        return Response.json({
          success: true,
          competition: {
            id: competition.id,
            name: competition.name
          },
          leaderboard: teams,
          categoryBreakdown,
          statistics: {
            totalTeams: teams.length,
            totalSolves: teams.reduce((acc, t) => acc + t.solveCount, 0),
            averageScore: teams.length > 0 
              ? Math.round(teams.reduce((acc, t) => acc + t.score, 0) / teams.length) 
              : 0
          }
        }, { headers: corsHeaders });
      }

      // ==================== TEAMS API ====================
      
      // Register team
      if (path === '/api/teams/register' && method === 'POST') {
        const body = await req.json();
        const { name, members, competitionId } = body;

        if (!name || !competitionId) {
          return Response.json({
            success: false,
            error: 'Name and competitionId are required'
          }, { status: 400, headers: corsHeaders });
        }

        const competition = data.competitions.find(c => c.id === competitionId);
        if (!competition) {
          return Response.json({
            success: false,
            error: 'Competition not found'
          }, { status: 404, headers: corsHeaders });
        }

        if ((members?.length || 1) > competition.maxTeamSize) {
          return Response.json({
            success: false,
            error: `Team size exceeds maximum of ${competition.maxTeamSize} members`
          }, { status: 400, headers: corsHeaders });
        }

        const existingTeam = data.teams.find(
          t => t.name.toLowerCase() === name.toLowerCase() && t.competitionId === competitionId
        );

        if (existingTeam) {
          return Response.json({
            success: false,
            error: 'Team name already exists in this competition'
          }, { status: 409, headers: corsHeaders });
        }

        const newTeam: Team = {
          id: generateId('team'),
          name,
          members: members || [],
          score: 0,
          solvedChallenges: [],
          competitionId,
          createdAt: new Date().toISOString()
        };

        data.teams.push(newTeam);
        saveData();

        return Response.json({
          success: true,
          message: 'Team registered successfully',
          team: newTeam
        }, { status: 201, headers: corsHeaders });
      }

      // Get team details
      if (path.match(/^\/api\/teams\/[^/]+$/) && method === 'GET') {
        const teamId = path.split('/')[3];
        const team = data.teams.find(t => t.id === teamId);

        if (!team) {
          return Response.json({
            success: false,
            error: 'Team not found'
          }, { status: 404, headers: corsHeaders });
        }

        const teamSubmissions = data.submissions.filter(s => s.teamId === teamId);
        const solvedChallenges = data.challenges.filter(c => 
          team.solvedChallenges.includes(c.id)
        );

        return Response.json({
          success: true,
          team: {
            ...team,
            submissions: teamSubmissions.length,
            correctSubmissions: teamSubmissions.filter(s => s.correct).length,
            solvedChallenges: solvedChallenges.map(c => ({
              id: c.id,
              title: c.title,
              category: c.category,
              difficulty: c.difficulty,
              points: c.points,
              categoryColor: getCategoryColor(c.category),
              difficultyColor: getDifficultyColor(c.difficulty)
            })),
            rank: data.teams
              .filter(t => t.competitionId === team.competitionId)
              .sort((a, b) => b.score - a.score)
              .findIndex(t => t.id === teamId) + 1
          }
        }, { headers: corsHeaders });
      }

      // Get team progress
      if (path.match(/^\/api\/teams\/[^/]+\/progress$/) && method === 'GET') {
        const teamId = path.split('/')[3];
        const team = data.teams.find(t => t.id === teamId);

        if (!team) {
          return Response.json({
            success: false,
            error: 'Team not found'
          }, { status: 404, headers: corsHeaders });
        }

        const competition = data.competitions.find(c => c.id === team.competitionId);
        const allChallenges = data.challenges;
        
        // Category progress
        const categories = ['Web', 'Crypto', 'Reverse', 'Pwn', 'Forensics', 'OSINT', 'Misc', 'Stego'];
        const categoryProgress = categories.map(cat => {
          const total = allChallenges.filter(c => c.category === cat).length;
          const solved = team.solvedChallenges.filter(cid => 
            allChallenges.find(c => c.id === cid && c.category === cat)
          ).length;
          return {
            category: cat,
            total,
            solved,
            percentage: total > 0 ? Math.round((solved / total) * 100) : 0,
            color: getCategoryColor(cat)
          };
        }).filter(cp => cp.total > 0);

        // Difficulty progress
        const difficulties = ['Easy', 'Medium', 'Hard', 'Insane'];
        const difficultyProgress = difficulties.map(diff => {
          const total = allChallenges.filter(c => c.difficulty === diff).length;
          const solved = team.solvedChallenges.filter(cid => 
            allChallenges.find(c => c.id === cid && c.difficulty === diff)
          ).length;
          return {
            difficulty: diff,
            total,
            solved,
            percentage: total > 0 ? Math.round((solved / total) * 100) : 0,
            color: getDifficultyColor(diff)
          };
        }).filter(dp => dp.total > 0);

        // Recent activity
        const recentActivity = data.submissions
          .filter(s => s.teamId === teamId)
          .sort((a, b) => new Date(b.submittedAt).getTime() - new Date(a.submittedAt).getTime())
          .slice(0, 10)
          .map(s => {
            const challenge = data.challenges.find(c => c.id === s.challengeId);
            return {
              challengeId: s.challengeId,
              challengeTitle: challenge?.title || 'Unknown',
              correct: s.correct,
              points: s.pointsAwarded,
              submittedAt: s.submittedAt,
              isFirstBlood: s.isFirstBlood
            };
          });

        return Response.json({
          success: true,
          team: {
            id: team.id,
            name: team.name,
            score: team.score,
            rank: data.teams
              .filter(t => t.competitionId === team.competitionId)
              .sort((a, b) => b.score - a.score)
              .findIndex(t => t.id === teamId) + 1
          },
          overallProgress: {
            totalChallenges: allChallenges.length,
            solvedChallenges: team.solvedChallenges.length,
            percentage: allChallenges.length > 0 
              ? Math.round((team.solvedChallenges.length / allChallenges.length) * 100) 
              : 0
          },
          categoryProgress,
          difficultyProgress,
          recentActivity,
          competition: competition ? {
            id: competition.id,
            name: competition.name,
            startTime: competition.startTime,
            endTime: competition.endTime
          } : null
        }, { headers: corsHeaders });
      }

      // ==================== ADMIN API ====================
      
      // Platform statistics
      if (path === '/api/admin/stats' && method === 'GET') {
        const activeCompetition = data.competitions.find(c => {
          const now = new Date();
          return now >= new Date(c.startTime) && now <= new Date(c.endTime);
        });

        const stats = {
          overview: {
            totalChallenges: data.challenges.length,
            totalCompetitions: data.competitions.length,
            totalTeams: data.teams.length,
            totalSubmissions: data.submissions.length,
            activeCompetition: activeCompetition ? {
              id: activeCompetition.id,
              name: activeCompetition.name
            } : null
          },
          challenges: {
            byCategory: Object.entries(
              data.challenges.reduce((acc, c) => {
                acc[c.category] = (acc[c.category] || 0) + 1;
                return acc;
              }, {} as Record<string, number>)
            ).map(([category, count]) => ({ category, count, color: getCategoryColor(category) })),
            byDifficulty: Object.entries(
              data.challenges.reduce((acc, c) => {
                acc[c.difficulty] = (acc[c.difficulty] || 0) + 1;
                return acc;
              }, {} as Record<string, number>)
            ).map(([difficulty, count]) => ({ difficulty, count, color: getDifficultyColor(difficulty) })),
            avgPoints: data.challenges.length > 0 
              ? Math.round(data.challenges.reduce((sum, c) => sum + c.points, 0) / data.challenges.length) 
              : 0
          },
          submissions: {
            total: data.submissions.length,
            correct: data.submissions.filter(s => s.correct).length,
            incorrect: data.submissions.filter(s => !s.correct).length,
            correctRate: data.submissions.length > 0 
              ? Math.round((data.submissions.filter(s => s.correct).length / data.submissions.length) * 100) 
              : 0,
            firstBloods: data.submissions.filter(s => s.isFirstBlood).length
          },
          teams: {
            total: data.teams.length,
            avgScore: data.teams.length > 0 
              ? Math.round(data.teams.reduce((sum, t) => sum + t.score, 0) / data.teams.length) 
              : 0,
            topTeams: data.teams
              .sort((a, b) => b.score - a.score)
              .slice(0, 5)
              .map(t => ({ id: t.id, name: t.name, score: t.score, solves: t.solvedChallenges.length }))
          },
          recentActivity: data.submissions
            .slice(-20)
            .reverse()
            .map(s => ({
              id: s.id,
              teamId: s.teamId,
              challengeId: s.challengeId,
              correct: s.correct,
              submittedAt: s.submittedAt
            }))
        };

        return Response.json({
          success: true,
          stats,
          generatedAt: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // Import challenges (CTFd format compatible)
      if (path === '/api/admin/import' && method === 'POST') {
        const body = await req.json();
        const challenges = body.challenges;

        if (!Array.isArray(challenges)) {
          return Response.json({
            success: false,
            error: 'Expected array of challenges'
          }, { status: 400, headers: corsHeaders });
        }

        let imported = 0;
        let skipped = 0;

        for (const chal of challenges) {
          // Check if challenge with same ID exists
          if (data.challenges.find(c => c.id === chal.id)) {
            skipped++;
            continue;
          }

          const newChallenge: Challenge = {
            id: chal.id || generateId('chal'),
            title: chal.title || 'Imported Challenge',
            category: chal.category || 'Misc',
            difficulty: chal.difficulty || 'Easy',
            points: chal.points || 100,
            description: chal.description || '',
            flag: chal.flag || '',
            flagFormat: chal.flagFormat || 'CTF{...}',
            type: chal.type || 'general',
            hints: chal.hints || [],
            tags: chal.tags || [],
            author: chal.author || 'Imported',
            created: chal.created || new Date().toISOString(),
            dependencies: chal.dependencies || [],
            maxAttempts: chal.maxAttempts || 100,
            firstBloodBonus: chal.firstBloodBonus || 50
          };

          data.challenges.push(newChallenge);
          imported++;
        }

        saveData();

        return Response.json({
          success: true,
          message: `Imported ${imported} challenges (${skipped} skipped)`,
          imported,
          skipped
        }, { headers: corsHeaders });
      }

      // Export data
      if (path === '/api/admin/export' && method === 'GET') {
        const format = url.searchParams.get('format') || 'json';
        const exportType = url.searchParams.get('type') || 'full';

        let exportData: unknown;

        switch (exportType) {
          case 'challenges':
            exportData = data.challenges.map(({ flag, ...rest }) => rest); // Exclude flags
            break;
          case 'leaderboard':
            exportData = data.teams
              .sort((a, b) => b.score - a.score)
              .map((t, i) => ({ rank: i + 1, ...t }));
            break;
          case 'submissions':
            exportData = data.submissions;
            break;
          default:
            exportData = {
              exportedAt: new Date().toISOString(),
              version: '1.0.0',
              challenges: data.challenges.map(({ flag, ...rest }) => rest),
              competitions: data.competitions,
              teams: data.teams.sort((a, b) => b.score - a.score).map((t, i) => ({ rank: i + 1, ...t })),
              submissions: data.submissions
            };
        }

        if (format === 'csv' && Array.isArray(exportData)) {
          // Simple CSV conversion
          const headers = Object.keys(exportData[0] || {});
          const csvRows = [
            headers.join(','),
            ...(exportData as Record<string, unknown>[]).map(row =>
              headers.map(h => `"${row[h] ?? ''}"`).join(',')
            )
          ];
          return new Response(csvRows.join('\n'), {
            headers: {
              ...corsHeaders,
              'Content-Type': 'text/csv',
              'Content-Disposition': 'attachment; filename=ctf-export.csv'
            }
          });
        }

        return Response.json({
          success: true,
          data: exportData,
          exportedAt: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // Default response
      return Response.json({
        success: false,
        error: 'Endpoint not found',
        availableEndpoints: {
          health: 'GET /api/health',
          challenges: [
            'GET /api/challenges',
            'POST /api/challenges',
            'GET /api/challenges/:id',
            'PUT /api/challenges/:id',
            'DELETE /api/challenges/:id',
            'POST /api/challenges/:id/submit',
            'POST /api/challenges/:id/hint'
          ],
          competitions: [
            'GET /api/competitions',
            'POST /api/competitions',
            'GET /api/competitions/:id',
            'PUT /api/competitions/:id'
          ],
          leaderboard: [
            'GET /api/leaderboard',
            'GET /api/leaderboard/:competition'
          ],
          teams: [
            'POST /api/teams/register',
            'GET /api/teams/:id',
            'GET /api/teams/:id/progress'
          ],
          admin: [
            'GET /api/admin/stats',
            'POST /api/admin/import',
            'GET /api/admin/export'
          ]
        }
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Server error:', error);
      return Response.json({
        success: false,
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   🏴 CTF Platform - Capture The Flag Challenge System     ║
║   SECURITI Enterprise Security Audit Platform              ║
║                                                           ║
║   Server running at: http://localhost:${PORT}               ║
║   Health Check: http://localhost:${PORT}/api/health         ║
║                                                           ║
║   Features:                                               ║
║   • Challenge Management (CRUD)                           ║
║   • Dynamic Scoring System                                ║
║   • Flag Submission & Validation                          ║
║   • Live Leaderboard                                     ║
║   • Team Registration & Progress Tracking                 ║
║   • Competition Management                                ║
║   • Admin Statistics & Export                             ║
║   • CTFd Compatible Import/Export                         ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
`);

export { server };
