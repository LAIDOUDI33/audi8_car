'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { 
  Flag, Trophy, Users, BarChart3, Shield, Search, Filter,
  Clock, Star, Target, CheckCircle2, XCircle, Zap, Lock,
  Eye, Upload, Download, Plus, RefreshCw, Medal, TrendingUp,
  AlertCircle, Info, ChevronRight, Timer, Award, Crown
} from 'lucide-react';

// Types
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
  hints?: { text: string; cost: number }[];
  tags: string[];
  author: string;
  created: string;
  dependencies: string[];
  maxAttempts: number;
  firstBloodBonus: number;
  solveCount?: number;
  currentPoints?: number;
  firstBloodTaken?: boolean;
  categoryColor?: string;
  difficultyColor?: string;
}

interface Competition {
  id: string;
  name: string;
  description: string;
  startTime: string;
  endTime: string;
  status: string;
  scoringType: string;
  maxTeamSize: number;
  teamCount?: number;
  duration?: { start: string; end: string; totalHours: number };
}

interface Team {
  id: string;
  name: string;
  members: string[];
  score: number;
  solvedChallenges: string[];
  competitionId: string;
  rank?: number;
  solveCount?: number;
}

interface LeaderboardEntry {
  id: string;
  name: string;
  score: number;
  solvedChallenges: string[];
  rank: number;
  solveCount: number;
  members: string[];
}

interface SubmissionResult {
  success: boolean;
  correct: boolean;
  pointsAwarded: number;
  isFirstBlood: boolean;
  message: string;
}

// Category colors mapping
const categoryColors: Record<string, string> = {
  Web: '#ef4444',
  Crypto: '#f59e0b',
  Reverse: '#10b981',
  Pwn: '#8b5cf6',
  Forensics: '#06b6d4',
  OSINT: '#ec4899',
  Misc: '#6b7280',
  Stego: '#84cc16'
};

const difficultyColors: Record<string, string> = {
  Easy: '#22c55e',
  Medium: '#f59e0b',
  Hard: '#ef4444',
  Insane: '#7c3aed'
};

const CTF_PORT = 3170;

export default function CTFDashboard() {
  const [activeTab, setActiveTab] = useState('challenges');
  
  // Data states
  const [challenges, setChallenges] = useState<Challenge[]>([]);
  const [competitions, setCompetitions] = useState<Competition[]>([]);
  const [leaderboard, setLeaderboard] = useState<LeaderboardEntry[]>([]);
  const [teams, setTeams] = useState<Team[]>([]);
  const [stats, setStats] = useState<Record<string, unknown> | null>(null);
  
  // UI states
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [difficultyFilter, setDifficultyFilter] = useState('all');
  
  // Dialog states
  const [selectedChallenge, setSelectedChallenge] = useState<Challenge | null>(null);
  const [flagInput, setFlagInput] = useState('');
  const [submitResult, setSubmitResult] = useState<SubmissionResult | null>(null);
  const [showSubmitDialog, setShowSubmitDialog] = useState(false);
  const [showCreateDialog, setShowCreateDialog] = useState(false);
  const [showHint, setShowHint] = useState<{ text: string; cost: number } | null>(null);
  
  // Create challenge form
  const [newChallenge, setNewChallenge] = useState({
    title: '',
    category: 'Web',
    difficulty: 'Easy',
    points: 100,
    description: '',
    flag: '',
    type: 'general',
    tags: ''
  });

  // Current team (simulated)
  const [currentTeamId] = useState('team-001');

  // API helper
  const apiCall = useCallback(async (endpoint: string, options?: RequestInit) => {
    try {
      const response = await fetch(`${endpoint}?XTransformPort=${CTF_PORT}`, {
        headers: {
          'Content-Type': 'application/json',
          ...options?.headers
        },
        ...options
      });
      return await response.json();
    } catch (error) {
      console.error('API Error:', error);
      return null;
    }
  }, []);

  // Load data functions
  const loadChallenges = useCallback(async () => {
    const params = new URLSearchParams();
    if (searchQuery) params.set('search', searchQuery);
    if (categoryFilter !== 'all') params.set('category', categoryFilter);
    if (difficultyFilter !== 'all') params.set('difficulty', difficultyFilter);
    
    const result = await apiCall(`/api/challenges?${params.toString()}`);
    if (result?.success) {
      setChallenges(result.challenges || []);
    }
  }, [apiCall, searchQuery, categoryFilter, difficultyFilter]);

  const loadCompetitions = useCallback(async () => {
    const result = await apiCall('/api/competitions');
    if (result?.success) {
      setCompetitions(result.competitions || []);
    }
  }, [apiCall]);

  const loadLeaderboard = useCallback(async () => {
    const result = await apiCall('/api/leaderboard?limit=50');
    if (result?.success) {
      setLeaderboard(result.leaderboard || []);
    }
  }, [apiCall]);

  const loadStats = useCallback(async () => {
    const result = await apiCall('/api/admin/stats');
    if (result?.success) {
      setStats(result.stats);
    }
  }, [apiCall]);

  // Initial load
  useEffect(() => {
    const init = async () => {
      setLoading(true);
      await Promise.all([
        loadChallenges(),
        loadCompetitions(),
        loadLeaderboard(),
        loadStats()
      ]);
      setLoading(false);
    };
    init();
  }, []); // Only run on mount

  // Reload on filter change
  useEffect(() => {
    if (!loading) {
      loadChallenges();
    }
  }, [searchQuery, categoryFilter, difficultyFilter, loading, loadChallenges]);

  // Submit flag handler
  const handleSubmitFlag = async () => {
    if (!selectedChallenge || !flagInput.trim()) return;
    
    const result = await apiCall(`/api/challenges/${selectedChallenge.id}/submit`, {
      method: 'POST',
      body: JSON.stringify({
        teamId: currentTeamId,
        flag: flagInput.trim()
      })
    });
    
    if (result) {
      setSubmitResult(result);
      if (result.correct) {
        // Refresh data
        await Promise.all([loadChallenges(), loadLeaderboard()]);
      }
    }
  };

  // Request hint handler
  const handleRequestHint = async (challengeId: string, hintIndex: number = 0) => {
    const result = await apiCall(`/api/challenges/${challengeId}/hint`, {
      method: 'POST',
      body: JSON.stringify({ teamId: currentTeamId, hintIndex })
    });
    
    if (result?.success) {
      setShowHint({ text: result.hint, cost: result.cost });
    }
  };

  // Create challenge handler
  const handleCreateChallenge = async () => {
    const result = await apiCall('/api/challenges', {
      method: 'POST',
      body: JSON.stringify({
        ...newChallenge,
        tags: newChallenge.tags.split(',').map(t => t.trim()).filter(Boolean)
      })
    });
    
    if (result?.success) {
      setShowCreateDialog(false);
      setNewChallenge({
        title: '',
        category: 'Web',
        difficulty: 'Easy',
        points: 100,
        description: '',
        flag: '',
        type: 'general',
        tags: ''
      });
      await loadChallenges();
    }
  };

  // Competition timer
  const CompetitionTimer = ({ competition }: { competition: Competition }) => {
    const [timeLeft, setTimeLeft] = useState<number>(0);

    useEffect(() => {
      const updateTimer = () => {
        const now = new Date().getTime();
        const end = new Date(competition.endTime).getTime();
        const diff = end - now;
        setTimeLeft(Math.max(0, diff));
      };
      
      updateTimer();
      const interval = setInterval(updateTimer, 1000);
      return () => clearInterval(interval);
    }, [competition.endTime]);

    const days = Math.floor(timeLeft / (1000 * 60 * 60 * 24));
    const hours = Math.floor((timeLeft % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));
    const minutes = Math.floor((timeLeft % (1000 * 60 * 60)) / (1000 * 60));
    const seconds = Math.floor((timeLeft % (1000 * 60)) / 1000);

    return (
      <div className="flex items-center gap-2 text-sm">
        <Timer className="h-4 w-4 text-orange-500" />
        <span className="font-mono font-bold text-orange-600">
          {days}d {hours}h {minutes}m {seconds}s
        </span>
      </div>
    );
  };

  // Render difficulty badge
  const DifficultyBadge = ({ difficulty }: { difficulty: string }) => (
    <Badge 
      variant="outline" 
      style={{ 
        borderColor: difficultyColors[difficulty] || '#6b7280',
        color: difficultyColors[difficulty] || '#6b7280'
      }}
    >
      {difficulty}
    </Badge>
  );

  // Render category badge
  const CategoryBadge = ({ category }: { category: string }) => (
    <Badge 
      style={{ 
        backgroundColor: categoryColors[category] || '#6b7280',
        color: 'white'
      }}
    >
      {category}
    </Badge>
  );

  // Leaderboard row with animation
  const LeaderboardRow = ({ entry, index }: { entry: LeaderboardEntry; index: number }) => {
    const getRankIcon = (rank: number) => {
      switch (rank) {
        case 1: return <Crown className="h-5 w-5 text-yellow-500" />;
        case 2: return <Medal className="h-5 w-5 text-gray-400" />;
        case 3: return <Medal className="h-5 w-5 text-amber-600" />;
        default: return <span className="text-sm font-mono text-muted-foreground">#{rank}</span>;
      }
    };

    return (
      <div 
        className={`flex items-center justify-between p-3 rounded-lg transition-all duration-300 hover:bg-muted/50 ${
          index < 3 ? 'bg-gradient-to-r from-yellow-50/50 to-transparent' : ''
        }`}
        style={{ animationDelay: `${index * 50}ms` }}
      >
        <div className="flex items-center gap-3">
          <div className="w-8 flex justify-center">{getRankIcon(entry.rank)}</div>
          <div>
            <p className="font-semibold">{entry.name}</p>
            <p className="text-xs text-muted-foreground">{entry.members.length} members</p>
          </div>
        </div>
        <div className="flex items-center gap-4">
          <div className="text-right">
            <p className="font-bold text-lg font-mono">{entry.score.toLocaleString()}</p>
            <p className="text-xs text-muted-foreground">{entry.solveCount} solves</p>
          </div>
          <TrendingUp className="h-4 w-4 text-green-500" />
        </div>
      </div>
    );
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[400px] gap-4">
        <div className="relative">
          <Flag className="h-12 w-12 text-primary animate-pulse" />
          <div className="absolute inset-0 bg-primary/20 rounded-full animate-ping" />
        </div>
        <p className="text-lg font-medium">Loading CTF Platform...</p>
        <Progress value={66} className="w-48" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h2 className="text-3xl font-bold flex items-center gap-3">
            <Flag className="h-8 w-8 text-red-500" />
            CTF Challenge Platform
          </h2>
          <p className="text-muted-foreground mt-1">
            Capture The Flag - SECURITI Enterprise Security Audit Platform
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => loadChallenges()}>
            <RefreshCw className="h-4 w-4 mr-2" />
            Refresh
          </Button>
          <Dialog open={showCreateDialog} onOpenChange={setShowCreateDialog}>
            <DialogTrigger asChild>
              <Button size="sm">
                <Plus className="h-4 w-4 mr-2" />
                New Challenge
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-lg">
              <DialogHeader>
                <DialogTitle>Create New Challenge</DialogTitle>
                <DialogDescription>Add a new CTF challenge to the platform</DialogDescription>
              </DialogHeader>
              <div className="grid gap-4 py-4">
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-sm font-medium mb-2 block">Title</label>
                    <Input 
                      value={newChallenge.title}
                      onChange={(e) => setNewChallenge({...newChallenge, title: e.target.value})}
                      placeholder="Challenge title"
                    />
                  </div>
                  <div>
                    <label className="text-sm font-medium mb-2 block">Points</label>
                    <Input 
                      type="number"
                      value={newChallenge.points}
                      onChange={(e) => setNewChallenge({...newChallenge, points: parseInt(e.target.value) || 100})}
                    />
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-sm font-medium mb-2 block">Category</label>
                    <Select value={newChallenge.category} onValueChange={(v) => setNewChallenge({...newChallenge, category: v})}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        {Object.keys(categoryColors).map(cat => (
                          <SelectItem key={cat} value={cat}>{cat}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <label className="text-sm font-medium mb-2 block">Difficulty</label>
                    <Select value={newChallenge.difficulty} onValueChange={(v) => setNewChallenge({...newChallenge, difficulty: v})}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="Easy">Easy</SelectItem>
                        <SelectItem value="Medium">Medium</SelectItem>
                        <SelectItem value="Hard">Hard</SelectItem>
                        <SelectItem value="Insane">Insane</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <div>
                  <label className="text-sm font-medium mb-2 block">Description</label>
                  <Textarea 
                    value={newChallenge.description}
                    onChange={(e) => setNewChallenge({...newChallenge, description: e.target.value})}
                    placeholder="Challenge description..."
                    rows={3}
                  />
                </div>
                <div>
                  <label className="text-sm font-medium mb-2 block">Flag</label>
                  <Input 
                    value={newChallenge.flag}
                    onChange={(e) => setNewChallenge({...newChallenge, flag: e.target.value})}
                    placeholder="CTF{...}"
                  />
                </div>
                <div>
                  <label className="text-sm font-medium mb-2 block">Tags (comma-separated)</label>
                  <Input 
                    value={newChallenge.tags}
                    onChange={(e) => setNewChallenge({...newChallenge, tags: e.target.value})}
                    placeholder="web, sqli, beginner"
                  />
                </div>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setShowCreateDialog(false)}>Cancel</Button>
                <Button onClick={handleCreateChallenge}>Create Challenge</Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>
      </div>

      {/* Stats Overview */}
      {stats && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <Card className="border-l-4 border-l-red-500">
            <CardContent className="pt-4 pb-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Challenges</p>
                  <p className="text-2xl font-bold">{(stats.overview as Record<string, unknown>)?.totalChallenges}</p>
                </div>
                <Flag className="h-8 w-8 text-red-500 opacity-50" />
              </div>
            </CardContent>
          </Card>
          <Card className="border-l-4 border-l-purple-500">
            <CardContent className="pt-4 pb-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Teams</p>
                  <p className="text-2xl font-bold">{(stats.overview as Record<string, unknown>)?.totalTeams}</p>
                </div>
                <Users className="h-8 w-8 text-purple-500 opacity-50" />
              </div>
            </CardContent>
          </Card>
          <Card className="border-l-4 border-l-green-500">
            <CardContent className="pt-4 pb-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Submissions</p>
                  <p className="text-2xl font-bold">{(stats.overview as Record<string, unknown>)?.totalSubmissions}</p>
                </div>
                <TrendingUp className="h-8 w-8 text-green-500 opacity-50" />
              </div>
            </CardContent>
          </Card>
          <Card className="border-l-4 border-l-blue-500">
            <CardContent className="pt-4 pb-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Success Rate</p>
                  <p className="text-2xl font-bold">{(stats.submissions as Record<string, unknown>)?.correctRate}%</p>
                </div>
                <Target className="h-8 w-8 text-blue-500 opacity-50" />
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-grid">
          <TabsTrigger value="challenges" className="gap-2">
            <Flag className="h-4 w-4" />
            <span className="hidden sm:inline">Challenges</span>
          </TabsTrigger>
          <TabsTrigger value="competitions" className="gap-2">
            <Trophy className="h-4 w-4" />
            <span className="hidden sm:inline">Competitions</span>
          </TabsTrigger>
          <TabsTrigger value="leaderboard" className="gap-2">
            <BarChart3 className="h-4 w-4" />
            <span className="hidden sm:inline">Leaderboard</span>
          </TabsTrigger>
          <TabsTrigger value="progress" className="gap-2">
            <Users className="h-4 w-4" />
            <span className="hidden sm:inline">My Progress</span>
          </TabsTrigger>
          <TabsTrigger value="admin" className="gap-2">
            <Shield className="h-4 w-4" />
            <span className="hidden sm:inline">Admin</span>
          </TabsTrigger>
        </TabsList>

        {/* CHALLENGES TAB */}
        <TabsContent value="challenges" className="mt-6 space-y-4">
          {/* Filters */}
          <Card>
            <CardContent className="pt-4">
              <div className="flex flex-col md:flex-row gap-4">
                <div className="relative flex-1">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search challenges..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-10"
                  />
                </div>
                <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                  <SelectTrigger className="w-full md:w-[150px]">
                    <Filter className="h-4 w-4 mr-2" />
                    <SelectValue placeholder="Category" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Categories</SelectItem>
                    {Object.keys(categoryColors).map(cat => (
                      <SelectItem key={cat} value={cat}>{cat}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Select value={difficultyFilter} onValueChange={setDifficultyFilter}>
                  <SelectTrigger className="w-full md:w-[140px]">
                    <SelectValue placeholder="Difficulty" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Levels</SelectItem>
                    <SelectItem value="Easy">Easy</SelectItem>
                    <SelectItem value="Medium">Medium</SelectItem>
                    <SelectItem value="Hard">Hard</SelectItem>
                    <SelectItem value="Insane">Insane</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </CardContent>
          </Card>

          {/* Challenge Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {challenges.map((challenge) => (
              <Card 
                key={challenge.id} 
                className="hover:shadow-md transition-all cursor-pointer group overflow-hidden"
                onClick={() => {
                  setSelectedChallenge(challenge);
                  setFlagInput('');
                  setSubmitResult(null);
                  setShowHint(null);
                  setShowSubmitDialog(true);
                }}
              >
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex-1 min-w-0">
                      <CardTitle className="text-base truncate group-hover:text-primary transition-colors">
                        {challenge.title}
                      </CardTitle>
                      <CardDescription className="line-clamp-2 mt-1">
                        {challenge.description}
                      </CardDescription>
                    </div>
                    <div className="flex flex-col items-end gap-1 shrink-0">
                      <CategoryBadge category={challenge.category} />
                    </div>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <DifficultyBadge difficulty={challenge.difficulty} />
                      {(challenge.solveCount ?? 0) > 0 && (
                        <span className="text-xs text-muted-foreground flex items-center gap-1">
                          <CheckCircle2 className="h-3 w-3 text-green-500" />
                          {challenge.solveCount} solves
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-1">
                      <Zap className="h-4 w-4 text-yellow-500" />
                      <span className="font-bold font-mono">
                        {challenge.currentPoints ?? challenge.points}
                      </span>
                    </div>
                  </div>
                  
                  {/* Tags */}
                  {challenge.tags && challenge.tags.length > 0 && (
                    <div className="flex flex-wrap gap-1 mt-3">
                      {challenge.tags.slice(0, 3).map(tag => (
                        <Badge key={tag} variant="secondary" className="text-xs">
                          {tag}
                        </Badge>
                      ))}
                      {challenge.tags.length > 3 && (
                        <Badge variant="secondary" className="text-xs">
                          +{challenge.tags.length - 3}
                        </Badge>
                      )}
                    </div>
                  )}
                  
                  {challenge.firstBloodTaken === false && (
                    <div className="mt-2 flex items-center gap-1 text-xs text-red-500">
                      <Award className="h-3 w-3" />
                      First Blood Available!
                    </div>
                  )}
                </CardContent>
              </Card>
            ))}
          </div>

          {challenges.length === 0 && (
            <Card>
              <CardContent className="py-12 text-center">
                <AlertCircle className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
                <p className="text-lg font-medium">No challenges found</p>
                <p className="text-muted-foreground">Try adjusting your filters or create a new challenge</p>
              </CardContent>
            </Card>
          )}

          {/* Submit Flag Dialog */}
          <Dialog open={showSubmitDialog} onOpenChange={setShowSubmitDialog}>
            <DialogContent className="max-w-lg">
              <DialogHeader>
                <DialogTitle className="flex items-center gap-2">
                  <Flag className="h-5 w-5 text-red-500" />
                  {selectedChallenge?.title}
                </DialogTitle>
                <DialogDescription>
                  Submit your flag to capture this challenge!
                </DialogDescription>
              </DialogHeader>
              
              {selectedChallenge && (
                <div className="space-y-4">
                  <div className="flex items-center gap-2 flex-wrap">
                    <CategoryBadge category={selectedChallenge.category} />
                    <DifficultyBadge difficulty={selectedChallenge.difficulty} />
                    <Badge variant="outline">
                      {selectedChallenge.currentPoints ?? selectedChallenge.points} pts
                    </Badge>
                    {selectedChallenge.solveCount !== undefined && selectedChallenge.solveCount > 0 && (
                      <Badge variant="secondary" className="gap-1">
                        <CheckCircle2 className="h-3 w-3" />
                        {selectedChallenge.solveCount} solved
                      </Badge>
                    )}
                  </div>

                  <Separator />

                  <div>
                    <p className="text-sm font-medium mb-2">Description</p>
                    <p className="text-sm text-muted-foreground bg-muted p-3 rounded-md">
                      {selectedChallenge.description}
                    </p>
                  </div>

                  {selectedChallenge.type && (
                    <div className="flex items-center gap-2 text-sm">
                      <Info className="h-4 w-4 text-blue-500" />
                      <span>Type: <strong>{selectedChallenge.type}</strong></span>
                    </div>
                  )}

                  <div>
                    <label className="text-sm font-medium mb-2 block">Enter Flag</label>
                    <div className="flex gap-2">
                      <Input
                        value={flagInput}
                        onChange={(e) => setFlagInput(e.target.value)}
                        placeholder={`Format: ${selectedChallenge.flagFormat}`}
                        onKeyDown={(e) => e.key === 'Enter' && handleSubmitFlag()}
                        className="font-mono"
                      />
                      <Button onClick={handleSubmitFlag} disabled={!flagInput.trim()}>
                        Submit
                      </Button>
                    </div>
                  </div>

                  {/* Result */}
                  {submitResult && (
                    <div className={`p-4 rounded-lg ${
                      submitResult.correct ? 'bg-green-50 border border-green-200' : 'bg-red-50 border border-red-200'
                    }`}>
                      <div className="flex items-start gap-2">
                        {submitResult.correct ? (
                          <CheckCircle2 className="h-5 w-5 text-green-600 shrink-0 mt-0.5" />
                        ) : (
                          <XCircle className="h-5 w-5 text-red-600 shrink-0 mt-0.5" />
                        )}
                        <div>
                          <p className={`font-medium ${submitResult.correct ? 'text-green-800' : 'text-red-800'}`}>
                            {submitResult.message}
                          </p>
                          {submitResult.pointsAwarded > 0 && (
                            <p className="text-sm text-green-700 mt-1">
                              +{submitResult.pointsAwarded} points earned
                              {submitResult.isFirstBlood && (
                                <span className="ml-2 font-bold">🎉 FIRST BLOOD!</span>
                              )}
                            </p>
                          )}
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Hint Section */}
                  <div className="flex items-center justify-between pt-2">
                    <Button 
                      variant="ghost" 
                      size="sm"
                      onClick={() => handleRequestHint(selectedChallenge.id, 0)}
                    >
                      <Eye className="h-4 w-4 mr-2" />
                      Get Hint (-{selectedChallenge.hints?.[0]?.cost || 25} pts)
                    </Button>
                    
                    {showHint && (
                      <div className="flex-1 ml-4 p-3 bg-yellow-50 border border-yellow-200 rounded-md">
                        <p className="text-sm text-yellow-800">
                          💡 {showHint.text}
                        </p>
                        <p className="text-xs text-yellow-600 mt-1">
                          Cost: -{showHint.cost} points
                        </p>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </DialogContent>
          </Dialog>
        </TabsContent>

        {/* COMPETITIONS TAB */}
        <TabsContent value="competitions" className="mt-6 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {competitions.map((comp) => (
              <Card key={comp.id} className="overflow-hidden">
                <div className={`h-2 ${
                  comp.status === 'active' ? 'bg-green-500' :
                  comp.status === 'upcoming' ? 'bg-blue-500' : 'bg-gray-400'
                }`} />
                <CardHeader>
                  <div className="flex items-start justify-between">
                    <div>
                      <CardTitle className="flex items-center gap-2">
                        <Trophy className="h-5 w-5 text-yellow-500" />
                        {comp.name}
                      </CardTitle>
                      <CardDescription className="mt-2">{comp.description}</CardDescription>
                    </div>
                    <Badge variant={
                      comp.status === 'active' ? 'default' :
                      comp.status === 'upcoming' ? 'secondary' : 'outline'
                    }>
                      {comp.status.toUpperCase()}
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Teams</span>
                      <span className="font-medium">{comp.teamCount || 0} / ∞</span>
                    </div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Max Team Size</span>
                      <span className="font-medium">{comp.maxTeamSize}</span>
                    </div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Scoring</span>
                      <Badge variant="outline" className="capitalize">{comp.scoringType}</Badge>
                    </div>
                    {comp.duration && (
                      <div className="flex items-center justify-between text-sm">
                        <span className="text-muted-foreground">Duration</span>
                        <span className="font-medium">{comp.duration.totalHours} hours</span>
                      </div>
                    )}
                    {comp.status === 'active' && <CompetitionTimer competition={comp} />}
                    {comp.status === 'upcoming' && (
                      <div className="flex items-center gap-2 text-sm text-blue-600">
                        <Clock className="h-4 w-4" />
                        Starts: {new Date(comp.startTime).toLocaleDateString()}
                      </div>
                    )}
                  </div>
                  <Separator className="my-4" />
                  <div className="flex gap-2">
                    <Button size="sm" className="flex-1" disabled={comp.status !== 'upcoming'}>
                      Register Team
                    </Button>
                    <Button size="sm" variant="outline">
                      View Details
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>

          {competitions.length === 0 && (
            <Card>
              <CardContent className="py-12 text-center">
                <Trophy className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
                <p className="text-lg font-medium">No competitions available</p>
                <p className="text-muted-foreground">Check back later for upcoming events</p>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* LEADERBOARD TAB */}
        <TabsContent value="leaderboard" className="mt-6 space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <BarChart3 className="h-5 w-5" />
                Live Leaderboard
              </CardTitle>
              <CardDescription>Real-time rankings of all teams</CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="max-h-[500px]">
                <div className="space-y-2 pr-4">
                  {leaderboard.map((entry, index) => (
                    <LeaderboardRow key={entry.id} entry={entry} index={index} />
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>

          {leaderboard.length === 0 && (
            <Card>
              <CardContent className="py-12 text-center">
                <BarChart3 className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
                <p className="text-lg font-medium">No leaderboard data</p>
                <p className="text-muted-foreground">Teams will appear here once they start solving challenges</p>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* MY PROGRESS TAB */}
        <TabsContent value="progress" className="mt-6 space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Team Stats */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Users className="h-5 w-5" />
                  Binary Exploitation Squad
                </CardTitle>
                <CardDescription>Your team's progress overview</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-3 gap-4 text-center">
                  <div className="p-3 bg-muted rounded-lg">
                    <p className="text-2xl font-bold text-primary">2,450</p>
                    <p className="text-xs text-muted-foreground">Total Points</p>
                  </div>
                  <div className="p-3 bg-muted rounded-lg">
                    <p className="text-2xl font-bold text-green-600">10</p>
                    <p className="text-xs text-muted-foreground">Solved</p>
                  </div>
                  <div className="p-3 bg-muted rounded-lg">
                    <p className="text-2xl font-bold">#1</p>
                    <p className="text-xs text-muted-foreground">Rank</p>
                  </div>
                </div>

                <div>
                  <div className="flex justify-between text-sm mb-2">
                    <span>Overall Progress</span>
                    <span>45%</span>
                  </div>
                  <Progress value={45} />
                </div>

                <div>
                  <p className="text-sm font-medium mb-3">Category Breakdown</p>
                  <div className="space-y-2">
                    {[
                      { cat: 'Web', solved: 3, total: 5 },
                      { cat: 'Crypto', solved: 2, total: 5 },
                      { cat: 'Pwn', solved: 1, total: 2 },
                      { cat: 'Forensics', solved: 1, total: 3 },
                      { cat: 'Misc', solved: 3, total: 3 },
                    ].map(({ cat, solved, total }) => (
                      <div key={cat} className="flex items-center gap-3">
                        <span className="w-20 text-sm truncate">{cat}</span>
                        <div className="flex-1 h-2 bg-muted rounded-full overflow-hidden">
                          <div 
                            className="h-full rounded-full"
                            style={{ 
                              width: `${(solved / total) * 100}%`,
                              backgroundColor: categoryColors[cat] || '#6b7280'
                            }}
                          />
                        </div>
                        <span className="text-xs text-muted-foreground w-10 text-right">
                          {solved}/{total}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Solved Challenges */}
            <Card>
              <CardHeader>
                <CardTitle>Solved Challenges</CardTitle>
                <CardDescription>Challenges your team has completed</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[350px]">
                  <div className="space-y-2">
                    {[
                      { title: 'SQL Injection 101', cat: 'Web', pts: 100, time: '2 hours ago' },
                      { title: 'CSRF Admin Takeover', cat: 'Web', pts: 250, time: '5 hours ago' },
                      { title: "Caesar's Secret Message", cat: 'Crypto', pts: 100, time: '1 day ago' },
                      { title: 'Buffer Overflow Basics', cat: 'Pwn', pts: 300, time: '1 day ago' },
                      { title: 'PCAP Analysis', cat: 'Forensics', pts: 150, time: '2 days ago' },
                      { title: 'Base64 Layers', cat: 'Crypto', pts: 80, time: '2 days ago' },
                      { title: 'Git Secrets', cat: 'Misc', pts: 100, time: '3 days ago' },
                      { title: 'QR Code Mystery', cat: 'Misc', pts: 80, time: '3 days ago' },
                      { title: 'Steganography Warmup', cat: 'Stego', pts: 120, time: '3 days ago' },
                      { title: 'Username Reconnaissance', cat: 'OSINT', pts: 100, time: '4 days ago' },
                    ].map((chal, i) => (
                      <div key={i} className="flex items-center justify-between p-2 rounded hover:bg-muted/50">
                        <div className="flex items-center gap-3">
                          <CheckCircle2 className="h-4 w-4 text-green-500 shrink-0" />
                          <div>
                            <p className="text-sm font-medium">{chal.title}</p>
                            <p className="text-xs text-muted-foreground">{chal.time}</p>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <CategoryBadge category={chal.cat} className="text-xs" />
                          <span className="text-sm font-mono font-medium">+{chal.pts}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ADMIN TAB */}
        <TabsContent value="admin" className="mt-6 space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Quick Stats */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Shield className="h-5 w-5" />
                  Platform Statistics
                </CardTitle>
              </CardHeader>
              <CardContent>
                {stats && (
                  <div className="space-y-4">
                    <div className="grid grid-cols-2 gap-4">
                      <div className="p-3 bg-muted rounded-lg text-center">
                        <p className="text-xl font-bold">{String((stats.overview as Record<string, unknown>)?.totalChallenges)}</p>
                        <p className="text-xs text-muted-foreground">Challenges</p>
                      </div>
                      <div className="p-3 bg-muted rounded-lg text-center">
                        <p className="text-xl font-bold">{String((stats.overview as Record<string, unknown>)?.totalTeams)}</p>
                        <p className="text-xs text-muted-foreground">Teams</p>
                      </div>
                      <div className="p-3 bg-muted rounded-lg text-center">
                        <p className="text-xl font-bold">{String((stats.submissions as Record<string, unknown>)?.correct)}</p>
                        <p className="text-xs text-muted-foreground">Correct Subs</p>
                      </div>
                      <div className="p-3 bg-muted rounded-lg text-center">
                        <p className="text-xl font-bold">{String((stats.submissions as Record<string, unknown>)?.firstBloods)}</p>
                        <p className="text-xs text-muted-foreground">First Bloods</p>
                      </div>
                    </div>

                    <Separator />

                    <div>
                      <p className="text-sm font-medium mb-2">Category Distribution</p>
                      <div className="flex flex-wrap gap-2">
                        {((stats.challenges as Record<string, unknown>)?.byCategory as Array<Record<string, unknown>>)?.map((cat: Record<string, unknown>) => (
                          <Badge 
                            key={String(cat.category)} 
                            variant="outline"
                            style={{ borderColor: String(cat.color) }}
                          >
                            {cat.category}: {cat.count}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Top Teams */}
            <Card>
              <CardHeader>
                <CardTitle>Top Performing Teams</CardTitle>
              </CardHeader>
              <CardContent>
                {stats && (
                  <div className="space-y-3">
                    {((stats.teams as Record<string, unknown>)?.topTeams as Array<Record<string, unknown>>)?.map((team: Record<string, unknown>, i: number) => (
                      <div key={String(team.id)} className="flex items-center justify-between p-2 rounded bg-muted/50">
                        <div className="flex items-center gap-3">
                          <span className="w-6 h-6 rounded-full bg-primary text-primary-foreground flex items-center justify-center text-xs font-bold">
                            {i + 1}
                          </span>
                          <span className="font-medium">{String(team.name)}</span>
                        </div>
                        <div className="flex items-center gap-3">
                          <span className="text-xs text-muted-foreground">
                            {String(team.solves)} solves
                          </span>
                          <span className="font-mono font-bold">
                            {String(team.score)}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Export Options */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle>Data Management</CardTitle>
                <CardDescription>Import and export platform data</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="flex flex-wrap gap-4">
                  <Button variant="outline" className="gap-2">
                    <Download className="h-4 w-4" />
                    Export All Data (JSON)
                  </Button>
                  <Button variant="outline" className="gap-2">
                    <Download className="h-4 w-4" />
                    Export Leaderboard (CSV)
                  </Button>
                  <Button variant="outline" className="gap-2">
                    <Upload className="h-4 w-4" />
                    Import Challenges (CTFd)
                  </Button>
                  <Button variant="outline" className="gap-2" onClick={loadStats}>
                    <RefreshCw className="h-4 w-4" />
                    Refresh Stats
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
