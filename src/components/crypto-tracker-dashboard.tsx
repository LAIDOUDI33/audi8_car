'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import { 
  Wallet, Search, Shield, AlertTriangle, FileText, Database, 
  Network, TrendingUp, Activity, Lock, Eye, Copy, ExternalLink,
  Bitcoin, Globe, BarChart3, Zap, Target, Fingerprint,
  ArrowRightLeft, Users, AlertCircle, CheckCircle2, XCircle
} from 'lucide-react';

// Types
interface WalletAnalysis {
  address: string;
  blockchain: string;
  summary: {
    balance: number;
    totalReceived: number;
    totalSent: number;
    txCount: number;
    firstSeen: string;
    lastActive: string;
  };
  transactions: any[];
  utxoAnalysis: any;
  riskIndicators: string[];
  databaseMatches: any[];
  addressType: string;
  activityLevel: string;
}

interface RiskAssessment {
  overallScore: number;
  riskLevel: string;
  riskColor: string;
  detectedFactors: string[];
  databaseHits: any[];
  recommendations: string[];
}

// Format crypto amount
const formatCrypto = (amount: number, symbol = '') => {
  if (amount >= 1000000) return `${symbol}${(amount / 1000000).toFixed(2)}M`;
  if (amount >= 1000) return `${symbol}${(amount / 1000).toFixed(2)}K`;
  return `${symbol}${amount.toFixed(4)}`;
};

// Format date
const formatDate = (dateStr: string) => {
  return new Date(dateStr).toLocaleDateString('en-US', {
    year: 'numeric', month: 'short', day: 'numeric'
  });
};

// Risk level color
const getRiskColor = (score: number) => {
  if (score >= 80) return 'bg-red-500 text-white';
  if (score >= 60) return 'bg-orange-500 text-white';
  if (score >= 40) return 'bg-yellow-500 text-black';
  if (score >= 20) return 'bg-green-500 text-white';
  return 'bg-blue-500 text-white';
};

export default function CryptoTrackerDashboard() {
  const [activeTab, setActiveTab] = useState('wallet');
  
  // Wallet Analysis State
  const [walletAddress, setWalletAddress] = useState('');
  const [blockchain, setBlockchain] = useState('bitcoin');
  const [walletAnalysis, setWalletAnalysis] = useState<WalletAnalysis | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  
  // Transaction Trace State
  const [traceInput, setTraceInput] = useState('');
  const [traceResult, setTraceResult] = useState<any>(null);
  const [isTracing, setIsTracing] = useState(false);
  
  // Clustering State
  const [clusterAddresses, setClusterAddresses] = useState('');
  const [clusterResult, setClusterResult] = useState<any>(null);
  const [isClustering, setIsClustering] = useState(false);
  
  // Risk Score State
  const [riskAddress, setRiskAddress] = useState('');
  const [riskResult, setRiskResult] = useState<RiskAssessment | null>(null);
  const [isScoring, setIsScoring] = useState(false);
  
  // Threat DB State
  const [threatSearch, setThreatSearch] = useState('');
  const [threatResults, setThreatResults] = useState<any>(null);
  const [threatCategory, setThreatCategory] = useState('ransomware');
  
  // Forensics Report State
  const [forensicsAddress, setForensicsAddress] = useState('');
  const [forensicsScope, setForensicsScope] = useState('standard');
  const [forensicsReport, setForensicsReport] = useState<any>(null);
  const [isGeneratingReport, setIsGeneratingReport] = useState(false);

  // API helper
  const apiCall = async (endpoint: string, options?: RequestInit) => {
    try {
      const response = await fetch(`/api/crypto-tracker${endpoint}?XTransformPort=3143`, {
        headers: { 'Content-Type': 'application/json' },
        ...options
      });
      return await response.json();
    } catch (error) {
      console.error('API Error:', error);
      return { error: 'Failed to connect to service' };
    }
  };

  // Wallet Analysis Handler
  const handleAnalyzeWallet = useCallback(async () => {
    if (!walletAddress.trim()) return;
    
    setIsAnalyzing(true);
    const result = await apiCall('/wallet/analyze', {
      method: 'POST',
      body: JSON.stringify({ address: walletAddress, blockchain })
    });
    
    if (result.success) {
      setWalletAnalysis(result.analysis);
    }
    setIsAnalyzing(false);
  }, [walletAddress, blockchain]);

  // Transaction Trace Handler
  const handleTraceTransaction = useCallback(async () => {
    if (!traceInput.trim()) return;
    
    setIsTracing(true);
    const isTxHash = traceInput.length === 64 && traceInput.startsWith('0');
    const result = await apiCall('/wallet/trace', {
      method: 'POST',
      body: JSON.stringify(isTxHash ? { txHash: traceInput } : { address: traceInput })
    });
    
    if (result.success) {
      setTraceResult(result.trace);
    }
    setIsTracing(false);
  }, [traceInput]);

  // Address Clustering Handler
  const handleClusterAddresses = useCallback(async () => {
    const addresses = clusterAddresses.split('\n').filter(a => a.trim());
    if (addresses.length === 0) return;
    
    setIsClustering(true);
    const result = await apiCall('/address/cluster', {
      method: 'POST',
      body: JSON.stringify({ addresses, heuristic: 'all' })
    });
    
    if (result.success) {
      setClusterResult(result.clustering);
    }
    setIsClustering(false);
  }, [clusterAddresses]);

  // Risk Scoring Handler
  const handleCalculateRisk = useCallback(async () => {
    if (!riskAddress.trim()) return;
    
    setIsScoring(true);
    const result = await apiCall('/risk/score', {
      method: 'POST',
      body: JSON.stringify({ address: riskAddress, scoringModel: 'advanced' })
    });
    
    if (result.success) {
      setRiskResult(result.riskAssessment);
    }
    setIsScoring(false);
  }, [riskAddress]);

  // Threat Database Search
  const handleThreatSearch = useCallback(async () => {
    const result = await apiCall(`/database/${threatCategory}?search=${encodeURIComponent(threatSearch)}`);
    if (result.success) {
      setThreatResults(result);
    }
  }, [threatSearch, threatCategory]);

  // Generate Forensics Report
  const handleGenerateReport = useCallback(async () => {
    if (!forensicsAddress.trim()) return;
    
    setIsGeneratingReport(true);
    const result = await apiCall('/reports/forensics', {
      method: 'POST',
      body: JSON.stringify({
        targetAddress: forensicsAddress,
        scope: forensicsScope,
        includeGraphData: true
      })
    });
    
    if (result.success) {
      setForensicsReport(result.report);
    }
    setIsGeneratingReport(false);
  }, [forensicsAddress, forensicsScope]);

  // Auto-format address input
  const formatAddressInput = (value: string, type: 'btc' | 'eth') => {
    let formatted = value.replace(/[^a-zA-Z0-9]/g, '');
    if (type === 'eth') {
      if (!formatted.startsWith('0x')) formatted = '0x' + formatted;
      formatted = formatted.slice(0, 42);
    } else {
      formatted = formatted.slice(0, 34);
    }
    return formatted;
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-slate-800 to-slate-900 p-6">
      <div className="max-w-7xl mx-auto">
        {/* Header */}
        <div className="mb-8">
          <div className="flex items-center gap-4 mb-2">
            <div className="p-3 bg-gradient-to-br from-emerald-500 to-teal-600 rounded-xl shadow-lg">
              <Shield className="w-8 h-8 text-white" />
            </div>
            <div>
              <h1 className="text-3xl font-bold text-white">Crypto Wallet Tracker</h1>
              <p className="text-slate-400">Blockchain Analysis & Forensics Tool</p>
            </div>
            <Badge variant="outline" className="ml-auto border-emerald-500/50 text-emerald-400">
              SECURITI Platform
            </Badge>
          </div>
        </div>

        {/* Main Tabs */}
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="grid grid-cols-5 bg-slate-800/50 p-1 rounded-xl">
            <TabsTrigger value="wallet" className="data-[state=active]:bg-slate-700 data-[state=active]:text-white">
              <Wallet className="w-4 h-4 mr-2" />
              Wallet Analysis
            </TabsTrigger>
            <TabsTrigger value="trace" className="data-[state=active]:bg-slate-700 data-[state=active]:text-white">
              <ArrowRightLeft className="w-4 h-4 mr-2" />
              Transaction Trace
            </TabsTrigger>
            <TabsTrigger value="clustering" className="data-[state=active]:bg-slate-700 data-[state=active]:text-white">
              <Users className="w-4 h-4 mr-2" />
              Clustering
            </TabsTrigger>
            <TabsTrigger value="threats" className="data-[state=active]:bg-slate-700 data-[state=active]:text-white">
              <AlertTriangle className="w-4 h-4 mr-2" />
              Threat Intel
            </TabsTrigger>
            <TabsTrigger value="reports" className="data-[state=active]:bg-slate-700 data-[state=active]:text-white">
              <FileText className="w-4 h-4 mr-2" />
              Reports
            </TabsTrigger>
          </TabsList>

          {/* ============================================================ */}
          {/* WALLET ANALYSIS TAB */}
          {/* ============================================================ */}
          <TabsContent value="wallet" className="space-y-6">
            <Card className="bg-slate-800/50 border-slate-700">
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <Fingerprint className="w-5 h-5 text-emerald-400" />
                  Wallet Address Analyzer
                </CardTitle>
                <CardDescription className="text-slate-400">
                  Analyze cryptocurrency wallets for balance, transactions, and risk indicators
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex flex-col md:flex-row gap-4">
                  <div className="flex-1">
                    <label className="text-sm text-slate-400 mb-2 block">Wallet Address</label>
                    <Input
                      placeholder={blockchain === 'ethereum' ? '0x...' : '1... or bc1...'}
                      value={walletAddress}
                      onChange={(e) => setWalletAddress(formatAddressInput(e.target.value, blockchain === 'ethereum' ? 'eth' : 'btc'))}
                      className="bg-slate-700/50 border-slate-600 text-white placeholder:text-slate-500"
                    />
                  </div>
                  <div className="w-full md:w-48">
                    <label className="text-sm text-slate-400 mb-2 block">Blockchain</label>
                    <Select value={blockchain} onValueChange={setBlockchain}>
                      <SelectTrigger className="bg-slate-700/50 border-slate-600 text-white">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent className="bg-slate-700 border-slate-600">
                        <SelectItem value="bitcoin">Bitcoin</SelectItem>
                        <SelectItem value="ethereum">Ethereum</SelectItem>
                        <SelectItem value="litecoin">Litecoin</SelectItem>
                        <SelectItem value="dogecoin">Dogecoin</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="flex items-end">
                    <Button 
                      onClick={handleAnalyzeWallet} 
                      disabled={isAnalyzing || !walletAddress}
                      className="bg-emerald-600 hover:bg-emerald-700 text-white px-8"
                    >
                      {isAnalyzing ? (
                        <>
                          <Activity className="w-4 h-4 mr-2 animate-spin" />
                          Analyzing...
                        </>
                      ) : (
                        <>
                          <Search className="w-4 h-4 mr-2" />
                          Analyze
                        </>
                      )}
                    </Button>
                  </div>
                </div>

                {/* Results */}
                {walletAnalysis && (
                  <div className="mt-6 space-y-6">
                    {/* Summary Cards */}
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Balance</p>
                          <p className="text-xl font-bold text-white">
                            {formatCrypto(walletAnalysis.summary.balance)}
                          </p>
                          <Badge variant="outline" className={`mt-2 ${walletAnalysis.addressType === 'whale' ? 'border-yellow-500 text-yellow-400' : 'border-slate-500 text-slate-400'}`}>
                            {walletAnalysis.addressType.toUpperCase()}
                          </Badge>
                        </CardContent>
                      </Card>
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Total Received</p>
                          <p className="text-xl font-bold text-green-400">
                            +{formatCrypto(walletAnalysis.summary.totalReceived)}
                          </p>
                        </CardContent>
                      </Card>
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Total Sent</p>
                          <p className="text-xl font-bold text-red-400">
                            -{formatCrypto(walletAnalysis.summary.totalSent)}
                          </p>
                        </CardContent>
                      </Card>
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Transactions</p>
                          <p className="text-xl font-bold text-white">
                            {walletAnalysis.summary.txCount.toLocaleString()}
                          </p>
                          <Badge variant="outline" className="mt-2 border-slate-500 text-slate-400">
                            {walletAnalysis.activityLevel}
                          </Badge>
                        </CardContent>
                      </Card>
                    </div>

                    {/* Risk Indicators & Database Matches */}
                    {(walletAnalysis.riskIndicators.length > 0 || walletAnalysis.databaseMatches.length > 0) && (
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        {walletAnalysis.riskIndicators.length > 0 && (
                          <Card className="bg-orange-900/30 border-orange-700/50">
                            <CardHeader className="pb-3">
                              <CardTitle className="text-sm text-orange-400 flex items-center gap-2">
                                <AlertCircle className="w-4 h-4" />
                                Risk Indicators
                              </CardTitle>
                            </CardHeader>
                            <CardContent>
                              <div className="flex flex-wrap gap-2">
                                {walletAnalysis.riskIndicators.map((indicator, i) => (
                                  <Badge key={i} variant="outline" className="border-orange-500/50 text-orange-300">
                                    {indicator}
                                  </Badge>
                                ))}
                              </div>
                            </CardContent>
                          </Card>
                        )}
                        {walletAnalysis.databaseMatches.length > 0 && (
                          <Card className="bg-red-900/30 border-red-700/50">
                            <CardHeader className="pb-3">
                              <CardTitle className="text-sm text-red-400 flex items-center gap-2">
                                <AlertTriangle className="w-4 h-4" />
                                Database Matches
                              </CardTitle>
                            </CardHeader>
                            <CardContent>
                              <div className="flex flex-wrap gap-2">
                                {walletAnalysis.databaseMatches.map((match, i) => (
                                  <Badge key={i} variant="outline" className="border-red-500/50 text-red-300">
                                    {match.type}: {match.match}
                                  </Badge>
                                ))}
                              </div>
                            </CardContent>
                          </Card>
                        )}
                      </div>
                    )}

                    {/* UTXO Analysis (Bitcoin only) */}
                    {walletAnalysis.utxoAnalysis && (
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardHeader>
                          <CardTitle className="text-sm text-white flex items-center gap-2">
                            <Database className="w-4 h-4 text-purple-400" />
                            UTXO Analysis
                          </CardTitle>
                        </CardHeader>
                        <CardContent>
                          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
                            <div>
                              <p className="text-xs text-slate-400">Total UTXOs</p>
                              <p className="text-lg font-semibold text-white">{walletAnalysis.utxoAnalysis.totalUTXOs}</p>
                            </div>
                            <div>
                              <p className="text-xs text-slate-400">Largest UTXO</p>
                              <p className="text-lg font-semibold text-white">{formatCrypto(walletAnalysis.utxoAnalysis.largestUTXO)}</p>
                            </div>
                            <div>
                              <p className="text-xs text-slate-400">Smallest UTXO</p>
                              <p className="text-lg font-semibold text-white">{formatCrypto(walletAnalysis.utxoAnalysis.smallestUTXO)}</p>
                            </div>
                            <div>
                              <p className="text-xs text-slate-400">Average Size</p>
                              <p className="text-lg font-semibold text-white">{formatCrypto(walletAnalysis.utxoAnalysis.averageUTXOSize)}</p>
                            </div>
                            <div>
                              <p className="text-xs text-slate-400">Dust UTXOs</p>
                              <p className="text-lg font-semibold text-yellow-400">{walletAnalysis.utxoAnalysis.dustUTXOs}</p>
                            </div>
                          </div>
                        </CardContent>
                      </Card>
                    )}

                    {/* Recent Transactions */}
                    <Card className="bg-slate-700/50 border-slate-600">
                      <CardHeader>
                        <CardTitle className="text-sm text-white flex items-center gap-2">
                          <Activity className="w-4 h-4 text-cyan-400" />
                          Recent Transactions
                        </CardTitle>
                      </CardHeader>
                      <CardContent>
                        <ScrollArea className="max-h-80">
                          <table className="w-full text-sm">
                            <thead>
                              <tr className="border-b border-slate-600">
                                <th className="text-left py-2 px-2 text-slate-400 font-medium">Direction</th>
                                <th className="text-left py-2 px-2 text-slate-400 font-medium">Amount</th>
                                <th className="text-left py-2 px-2 text-slate-400 font-medium hidden md:table-cell">From/To</th>
                                <th className="text-right py-2 px-2 text-slate-400 font-medium">Date</th>
                              </tr>
                            </thead>
                            <tbody>
                              {walletAnalysis.transactions.slice(0, 15).map((tx, i) => (
                                <tr key={i} className="border-b border-slate-700/50 hover:bg-slate-600/30">
                                  <td className="py-2 px-2">
                                    <Badge variant={tx.direction === 'in' ? 'default' : 'secondary'} 
                                      className={tx.direction === 'in' ? 'bg-green-600' : 'bg-red-600'}>
                                      {tx.direction === 'in' ? 'IN' : 'OUT'}
                                    </Badge>
                                  </td>
                                  <td className={`py-2 px-2 font-mono ${tx.direction === 'in' ? 'text-green-400' : 'text-red-400'}`}>
                                    {tx.direction === 'in' ? '+' : '-'}{formatCrypto(tx.amount)}
                                  </td>
                                  <td className="py-2 px-2 font-mono text-slate-300 hidden md:table-cell truncate max-w-[200px]">
                                    {tx.direction === 'in' ? tx.from : tx.to}
                                  </td>
                                  <td className="py-2 px-2 text-slate-400 text-right">
                                    {formatDate(tx.timestamp)}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </ScrollArea>
                      </CardContent>
                    </Card>
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          {/* ============================================================ */}
          {/* TRANSACTION TRACE TAB */}
          {/* ============================================================ */}
          <TabsContent value="trace" className="space-y-6">
            <Card className="bg-slate-800/50 border-slate-700">
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <Network className="w-5 h-5 text-cyan-400" />
                  Transaction Flow Tracer
                </CardTitle>
                <CardDescription className="text-slate-400">
                  Trace fund movements through the blockchain network
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex flex-col md:flex-row gap-4">
                  <div className="flex-1">
                    <label className="text-sm text-slate-400 mb-2 block">Transaction Hash or Address</label>
                    <Input
                      placeholder="Enter TX hash or wallet address..."
                      value={traceInput}
                      onChange={(e) => setTraceInput(e.target.value)}
                      className="bg-slate-700/50 border-slate-600 text-white placeholder:text-slate-500"
                    />
                  </div>
                  <div className="flex items-end">
                    <Button 
                      onClick={handleTraceTransaction}
                      disabled={isTracing || !traceInput}
                      className="bg-cyan-600 hover:bg-cyan-700 text-white px-8"
                    >
                      {isTracing ? (
                        <>
                          <Activity className="w-4 h-4 mr-2 animate-spin" />
                          Tracing...
                        </>
                      ) : (
                        <>
                          <ArrowRightLeft className="w-4 h-4 mr-2" />
                          Trace Funds
                        </>
                      )}
                    </Button>
                  </div>
                </div>

                {traceResult && (
                  <div className="mt-6 space-y-6">
                    {/* Fund Flow Summary */}
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Total Traced</p>
                          <p className="text-xl font-bold text-white">{formatCrypto(traceResult.fundFlow.totalTraced)}</p>
                        </CardContent>
                      </Card>
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Nodes Found</p>
                          <p className="text-xl font-bold text-cyan-400">{traceResult.graph.nodes.length}</p>
                        </CardContent>
                      </Card>
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Connections</p>
                          <p className="text-xl font-bold text-purple-400">{traceResult.graph.edges.length}</p>
                        </CardContent>
                      </Card>
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Confidence</p>
                          <p className="text-xl font-bold text-emerald-400">{(traceResult.confidence * 100).toFixed(0)}%</p>
                        </CardContent>
                      </Card>
                    </div>

                    {/* Endpoint Distribution */}
                    <Card className="bg-slate-700/50 border-slate-600">
                      <CardHeader>
                        <CardTitle className="text-sm text-white">Fund Endpoints</CardTitle>
                      </CardHeader>
                      <CardContent>
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                          <div className="bg-blue-900/30 p-3 rounded-lg border border-blue-700/50">
                            <p className="text-xs text-blue-400">Exchanges</p>
                            <p className="text-2xl font-bold text-white">{traceResult.fundFlow.endpoints.exchanges}</p>
                          </div>
                          <div className="bg-purple-900/30 p-3 rounded-lg border border-purple-700/50">
                            <p className="text-xs text-purple-400">Mixers</p>
                            <p className="text-2xl font-bold text-white">{traceResult.fundFlow.endpoints.mixers}</p>
                          </div>
                          <div className="bg-green-900/30 p-3 rounded-lg border border-green-700/50">
                            <p className="text-xs text-green-400">Private Wallets</p>
                            <p className="text-2xl font-bold text-white">{traceResult.fundFlow.endpoints.privateWallets}</p>
                          </div>
                          <div className="bg-gray-900/30 p-3 rounded-lg border border-gray-700/50">
                            <p className="text-xs text-gray-400">Unknown</p>
                            <p className="text-2xl font-bold text-white">{traceResult.fundFlow.endpoints.unknown}</p>
                          </div>
                        </div>
                      </CardContent>
                    </Card>

                    {/* Taint Analysis */}
                    {traceResult.taintAnalysis && (
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardHeader>
                          <CardTitle className="text-sm text-white flex items-center gap-2">
                            <Zap className="w-4 h-4 text-yellow-400" />
                            Taint Analysis
                          </CardTitle>
                        </CardHeader>
                        <CardContent>
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                            <div>
                              <p className="text-xs text-slate-400 mb-1">Direct Taint</p>
                              <div className="flex items-center gap-2">
                                <div className="flex-1 bg-slate-600 rounded-full h-3 overflow-hidden">
                                  <div 
                                    className="h-full bg-gradient-to-r from-red-500 to-orange-500"
                                    style={{ width: `${Math.min(traceResult.taintAnalysis.directTaint, 100)}%` }}
                                  />
                                </div>
                                <span className="text-white font-mono">{traceResult.taintAnalysis.directTaint}%</span>
                              </div>
                            </div>
                            <div>
                              <p className="text-xs text-slate-400 mb-1">Indirect Taint</p>
                              <div className="flex items-center gap-2">
                                <div className="flex-1 bg-slate-600 rounded-full h-3 overflow-hidden">
                                  <div 
                                    className="h-full bg-gradient-to-r from-yellow-500 to-amber-500"
                                    style={{ width: `${Math.min(traceResult.taintAnalysis.indirectTaint, 100)}%` }}
                                  />
                                </div>
                                <span className="text-white font-mono">{traceResult.taintAnalysis.indirectTaint}%</span>
                              </div>
                            </div>
                          </div>
                          {traceResult.taintAnalysis.taintSources.length > 0 && (
                            <div className="mt-4 space-y-2">
                              <p className="text-xs text-slate-400">Taint Sources:</p>
                              {traceResult.taintAnalysis.taintSources.map((source: any, i: number) => (
                                <Badge key={i} variant="outline" className="border-red-500/50 text-red-300 mr-2">
                                  {source.source} ({source.taintPercentage}%)
                                </Badge>
                              ))}
                            </div>
                          )}
                        </CardContent>
                      </Card>
                    )}

                    {/* Visual Graph Representation */}
                    <Card className="bg-slate-700/50 border-slate-600">
                      <CardHeader>
                        <CardTitle className="text-sm text-white flex items-center gap-2">
                          <BarChart3 className="w-4 h-4 text-pink-400" />
                          Transaction Graph Visualization
                        </CardTitle>
                      </CardHeader>
                      <CardContent>
                        <div className="relative bg-slate-900/50 rounded-lg p-4 min-h-[300px] overflow-auto">
                          <svg viewBox="0 0 800 300" className="w-full h-auto">
                            {/* Draw nodes and edges simplified representation */}
                            {traceResult.graph.nodes.slice(0, 15).map((node: any, i: number) => {
                              const x = 100 + (i % 5) * 140;
                              const y = 80 + Math.floor(i / 5) * 100;
                              const isHighRisk = node.riskScore > 70;
                              
                              return (
                                <g key={node.id}>
                                  <circle
                                    cx={x}
                                    cy={y}
                                    r={15 + node.value / 10}
                                    fill={isHighRisk ? '#ef4444' : node.type === 'mixer' ? '#a855f7' : '#22c55e'}
                                    opacity={0.8}
                                    stroke="#fff"
                                    strokeWidth={node.id === 'root' ? 3 : 1}
                                  />
                                  <text
                                    x={x}
                                    y={y + 35}
                                    textAnchor="middle"
                                    fill="#94a3b8"
                                    fontSize="8"
                                  >
                                    {node.label?.substring(0, 10)}...
                                  </text>
                                </g>
                              );
                            })}
                            {/* Draw edges */}
                            {traceResult.graph.edges.slice(0, 20).map((edge: any, i: number) => {
                              const fromNode = traceResult.graph.nodes.find((n: any) => n.id === edge.from);
                              const toNode = traceResult.graph.nodes.find((n: any) => n.id === edge.to);
                              if (!fromNode || !toNode) return null;
                              
                              const fx = 100 + (traceResult.graph.nodes.indexOf(fromNode) % 5) * 140;
                              const fy = 80 + Math.floor(traceResult.graph.nodes.indexOf(fromNode) / 5) * 100;
                              const tx = 100 + (traceResult.graph.nodes.indexOf(toNode) % 5) * 140;
                              const ty = 80 + Math.floor(traceResult.graph.nodes.indexOf(toNode) / 5) * 100;
                              
                              return (
                                <line
                                  key={i}
                                  x1={fx}
                                  y1={fy}
                                  x2={tx}
                                  y2={ty}
                                  stroke="#475569"
                                  strokeWidth={1 + edge.value}
                                  markerEnd="url(#arrowhead)"
                                />
                              );
                            })}
                            <defs>
                              <marker id="arrowhead" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto">
                                <polygon points="0 0, 10 3.5, 0 7" fill="#475569" />
                              </marker>
                            </defs>
                          </svg>
                          
                          {/* Legend */}
                          <div className="absolute bottom-2 left-2 flex gap-4 text-xs">
                            <div className="flex items-center gap-1">
                              <div className="w-3 h-3 rounded-full bg-green-500"></div>
                              <span className="text-slate-400">Normal</span>
                            </div>
                            <div className="flex items-center gap-1">
                              <div className="w-3 h-3 rounded-full bg-purple-500"></div>
                              <span className="text-slate-400">Mixer</span>
                            </div>
                            <div className="flex items-center gap-1">
                              <div className="w-3 h-3 rounded-full bg-red-500"></div>
                              <span className="text-slate-400">High Risk</span>
                            </div>
                          </div>
                        </div>
                      </CardContent>
                    </Card>

                    {/* Trace Paths */}
                    <Card className="bg-slate-700/50 border-slate-600">
                      <CardHeader>
                        <CardTitle className="text-sm text-white">Detected Trace Paths</CardTitle>
                      </CardHeader>
                      <CardContent>
                        <div className="space-y-3">
                          {traceResult.tracePaths.map((path: any, i: number) => (
                            <div key={path.pathId} className="bg-slate-800/50 p-3 rounded-lg border border-slate-600">
                              <div className="flex items-center justify-between mb-2">
                                <span className="text-sm font-medium text-white">{path.pathId}</span>
                                <div className="flex gap-2">
                                  {path.involvesMixing && (
                                    <Badge variant="outline" className="border-purple-500/50 text-purple-300 text-xs">
                                      Mixing Detected
                                    </Badge>
                                  )}
                                  {path.involvesExchange && (
                                    <Badge variant="outline" className="border-blue-500/50 text-blue-300 text-xs">
                                      Exchange Contact
                                    </Badge>
                                  )}
                                </div>
                              </div>
                              <p className="text-xs text-slate-400">
                                Hops: {path.hops} | Value: {formatCrypto(path.totalValue)}
                              </p>
                            </div>
                          ))}
                        </div>
                      </CardContent>
                    </Card>
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          {/* ============================================================ */}
          {/* CLUSTERING TAB */}
          {/* ============================================================ */}
          <TabsContent value="clustering" className="space-y-6">
            <Card className="bg-slate-800/50 border-slate-700">
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <Users className="w-5 h-5 text-violet-400" />
                  Address Clustering Engine
                </CardTitle>
                <CardDescription className="text-slate-400">
                  Group related addresses using heuristic clustering algorithms
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-4">
                  <div>
                    <label className="text-sm text-slate-400 mb-2 block">
                      Addresses (one per line)
                    </label>
                    <textarea
                      placeholder={"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\nbc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh\n0x742d35Cc6634C0532925a3b844Bc9e7595f..."}
                      value={clusterAddresses}
                      onChange={(e) => setClusterAddresses(e.target.value)}
                      rows={4}
                      className="w-full bg-slate-700/50 border-slate-600 text-white rounded-md p-3 placeholder:text-slate-500 resize-none focus:ring-2 focus:ring-violet-500 focus:border-transparent"
                    />
                  </div>
                  <Button 
                    onClick={handleClusterAddresses}
                    disabled={isClustering || !clusterAddresses.trim()}
                    className="bg-violet-600 hover:bg-violet-700 text-white"
                  >
                    {isClustering ? (
                      <>
                        <Activity className="w-4 h-4 mr-2 animate-spin" />
                        Clustering...
                      </>
                    ) : (
                      <>
                        <Target className="w-4 h-4 mr-2" />
                        Run Clustering Analysis
                      </>
                    )}
                  </Button>
                </div>

                {clusterResult && (
                  <div className="mt-6 space-y-6">
                    {/* Summary */}
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Input Addresses</p>
                          <p className="text-xl font-bold text-white">{clusterResult.inputAddresses.length}</p>
                        </CardContent>
                      </Card>
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Clusters Found</p>
                          <p className="text-xl font-bold text-violet-400">{clusterResult.totalClusters}</p>
                        </CardContent>
                      </Card>
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Discovered Addresses</p>
                          <p className="text-xl font-bold text-cyan-400">
                            {clusterResult.clusters.reduce((sum: number, c: any) => sum + c.discoveredAddresses.length, 0)}
                          </p>
                        </CardContent>
                      </Card>
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4">
                          <p className="text-xs text-slate-400 mb-1">Unclustered</p>
                          <p className="text-xl font-bold text-slate-400">{clusterResult.unclusteredAddresses}</p>
                        </CardContent>
                      </Card>
                    </div>

                    {/* Cluster Details */}
                    <div className="space-y-4">
                      {clusterResult.clusters.map((cluster: any, idx: number) => (
                        <Card key={cluster.clusterId} className="bg-slate-700/50 border-slate-600">
                          <CardHeader className="pb-3">
                            <div className="flex items-center justify-between">
                              <CardTitle className="text-sm text-white flex items-center gap-2">
                                <div className="w-3 h-3 rounded-full bg-violet-500"></div>
                                {cluster.clusterId}
                              </CardTitle>
                              <div className="flex items-center gap-2">
                                <Badge variant="outline" className="border-slate-500 text-slate-300">
                                  Confidence: {(cluster.confidence * 100).toFixed(0)}%
                                </Badge>
                                <Badge 
                                  variant="outline" 
                                  className={
                                    cluster.riskScore > 70 ? 'border-red-500 text-red-400' :
                                    cluster.riskScore > 40 ? 'border-yellow-500 text-yellow-400' :
                                    'border-green-500 text-green-400'
                                  }
                                >
                                  Risk: {cluster.riskScore}/100
                                </Badge>
                              </div>
                            </div>
                          </CardHeader>
                          <CardContent>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                              <div>
                                <p className="text-xs text-slate-400 mb-2">Original Addresses ({cluster.addresses.length})</p>
                                <div className="space-y-1">
                                  {cluster.addresses.map((addr: string, i: number) => (
                                    <code key={i} className="block text-xs bg-slate-800 p-2 rounded text-emerald-300 font-mono truncate">
                                      {addr}
                                    </code>
                                  ))}
                                </div>
                              </div>
                              <div>
                                <p className="text-xs text-slate-400 mb-2">Discovered Addresses ({cluster.discoveredAddresses.length})</p>
                                <div className="space-y-1">
                                  {cluster.discoveredAddresses.map((addr: string, i: number) => (
                                    <code key={i} className="block text-xs bg-slate-800 p-2 rounded text-cyan-300 font-mono truncate">
                                      {addr}
                                    </code>
                                  ))}
                                </div>
                              </div>
                            </div>
                            
                            <Separator className="my-3 bg-slate-600" />
                            
                            <div className="flex flex-wrap gap-2">
                              <span className="text-xs text-slate-400">Heuristics:</span>
                              {cluster.heuristicsApplied.map((h: string, i: number) => (
                                <Badge key={i} variant="outline" className="border-violet-500/50 text-violet-300 text-xs">
                                  {h}
                                </Badge>
                              ))}
                              <Badge variant="outline" className="border-blue-500/50 text-blue-300 text-xs ml-auto">
                                Attribution: {cluster.attribution}
                              </Badge>
                            </div>
                          </CardContent>
                        </Card>
                      ))}
                    </div>

                    {/* Entity Hints */}
                    {clusterResult.entityHints && clusterResult.entityHints.length > 0 && (
                      <Card className="bg-blue-900/30 border-blue-700/50">
                        <CardHeader>
                          <CardTitle className="text-sm text-blue-400 flex items-center gap-2">
                            <Globe className="w-4 h-4" />
                            Entity Resolution Hints
                          </CardTitle>
                        </CardHeader>
                        <CardContent>
                          {clusterResult.entityHints.map((hint: any, i: number) => (
                            <div key={i} className="bg-slate-800/50 p-3 rounded-lg mb-2 last:mb-0">
                              <div className="flex items-center justify-between">
                                <span className="font-medium text-white">{hint.possibleIdentity}</span>
                                <Badge variant="outline" className="border-blue-500/50 text-blue-300">
                                  {(hint.confidence * 100).toFixed(0)}% confidence
                                </Badge>
                              </div>
                              <p className="text-xs text-slate-400 mt-1">
                                Evidence: {hint.evidenceTypes.join(', ')}
                              </p>
                            </div>
                          ))}
                        </CardContent>
                      </Card>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          {/* ============================================================ */}
          {/* THREAT INTEL TAB */}
          {/* ============================================================ */}
          <TabsContent value="threats" className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              {/* Search Panel */}
              <Card className="bg-slate-800/50 border-slate-700 lg:col-span-1">
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <Database className="w-5 h-5 text-red-400" />
                    Threat Databases
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div>
                    <label className="text-sm text-slate-400 mb-2 block">Database Category</label>
                    <Select value={threatCategory} onValueChange={setThreatCategory}>
                      <SelectTrigger className="bg-slate-700/50 border-slate-600 text-white">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent className="bg-slate-700 border-slate-600">
                        <SelectItem value="ransomware">🔒 Ransomware Addresses</SelectItem>
                        <SelectItem value="darknet">🌐 Darknet Marketplaces</SelectItem>
                        <SelectItem value="sanctioned">⚠️ Sanctioned Entities</SelectItem>
                        <SelectItem value="exchange-hacks">💰 Exchange Hack Funds</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  
                  <div>
                    <label className="text-sm text-slate-400 mb-2 block">Search Query</label>
                    <Input
                      placeholder="Search by name, entity, or address..."
                      value={threatSearch}
                      onChange={(e) => setThreatSearch(e.target.value)}
                      onKeyDown={(e) => e.key === 'Enter' && handleThreatSearch()}
                      className="bg-slate-700/50 border-slate-600 text-white placeholder:text-slate-500"
                    />
                  </div>
                  
                  <Button 
                    onClick={handleThreatSearch}
                    className="w-full bg-red-600 hover:bg-red-700 text-white"
                  >
                    <Search className="w-4 h-4 mr-2" />
                    Search Database
                  </Button>

                  {/* Quick Stats */}
                  <div className="pt-4 border-t border-slate-700">
                    <p className="text-xs text-slate-400 mb-3">Database Statistics</p>
                    <div className="space-y-2">
                      <div className="flex justify-between items-center">
                        <span className="text-sm text-slate-300">Ransomware</span>
                        <Badge variant="outline" className="border-red-500/50 text-red-400">8 families</Badge>
                      </div>
                      <div className="flex justify-between items-center">
                        <span className="text-sm text-slate-300">Darknet Markets</span>
                        <Badge variant="outline" className="border-purple-500/50 text-purple-400">8 markets</Badge>
                      </div>
                      <div className="flex justify-between items-center">
                        <span className="text-sm text-slate-300">Sanctioned</span>
                        <Badge variant="outline" className="border-orange-500/50 text-orange-400">8 entities</Badge>
                      </div>
                      <div className="flex justify-between items-center">
                        <span className="text-sm text-slate-300">Exchange Hacks</span>
                        <Badge variant="outline" className="border-yellow-500/50 text-yellow-400">8 incidents</Badge>
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>

              {/* Results Panel */}
              <Card className="bg-slate-800/50 border-slate-700 lg:col-span-2">
                <CardHeader>
                  <CardTitle className="text-white flex items-center justify-between">
                    <span>Search Results</span>
                    {threatResults && (
                      <Badge variant="outline" className="border-emerald-500 text-emerald-400">
                        {threatResults.count} results
                      </Badge>
                    )}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {!threatResults && (
                    <div className="flex flex-col items-center justify-center py-12 text-slate-500">
                      <Database className="w-12 h-12 mb-4 opacity-50" />
                      <p>Select a database and search to view results</p>
                    </div>
                  )}
                  
                  {threatResults && threatResults.data.length === 0 && (
                    <div className="flex flex-col items-center justify-center py-12 text-slate-500">
                      <XCircle className="w-12 h-12 mb-4 opacity-50" />
                      <p>No results found for your search</p>
                    </div>
                  )}

                  {threatResults && threatResults.data.length > 0 && (
                    <ScrollArea className="max-h-[600px]">
                      <div className="space-y-3">
                        {threatResults.data.map((item: any, idx: number) => (
                          <div key={idx} className="bg-slate-700/50 p-4 rounded-lg border border-slate-600 hover:border-red-500/30 transition-colors">
                            <div className="flex items-start justify-between mb-2">
                              <h4 className="font-semibold text-white">
                                {item.name || item.marketplace || item.entity || item.exchange}
                              </h4>
                              <Badge 
                                variant="outline"
                                className={
                                  item.status === 'active' ? 'border-red-500 text-red-400' :
                                  item.status === 'seized' ? 'border-blue-400 text-blue-400' :
                                  'border-yellow-500 text-yellow-400'
                                }
                              >
                                {item.status}
                              </Badge>
                            </div>
                            
                            {item.family && (
                              <p className="text-sm text-slate-400 mb-2">Family: {item.family}</p>
                            )}
                            {item.country && (
                              <p className="text-sm text-slate-400 mb-2">Country: {item.country}</p>
                            )}
                            {item.sanctionType && (
                              <p className="text-sm text-slate-400 mb-2">Type: {item.sanctionType}</p>
                            )}
                            {item.hackDate && (
                              <p className="text-sm text-slate-400 mb-2">Date: {formatDate(item.hackDate)}</p>
                            )}
                            {item.lostAmount && (
                              <p className="text-sm text-orange-400 mb-2">
                                Lost: {formatCrypto(item.lostAmount)} {item.currency}
                              </p>
                            )}
                            {item.notes && (
                              <p className="text-sm text-slate-300 mt-2 italic">{item.notes}</p>
                            )}
                            
                            {/* Addresses */}
                            <div className="mt-3 pt-3 border-t border-slate-600">
                              <p className="text-xs text-slate-400 mb-2">Associated Addresses:</p>
                              <div className="space-y-1">
                                {(item.addresses || []).slice(0, 3).map((addr: string, i: number) => (
                                  <code key={i} className="block text-xs bg-slate-800 p-2 rounded font-mono text-red-300 truncate">
                                    {addr}
                                  </code>
                                ))}
                                {(item.addresses || []).length > 3 && (
                                  <p className="text-xs text-slate-500">
                                    ...and {(item.addresses || []).length - 3} more
                                  </p>
                                )}
                              </div>
                            </div>
                          </div>
                        ))}
                      </div>
                    </ScrollArea>
                  )}
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          {/* ============================================================ */}
          {/* REPORTS TAB */}
          {/* ============================================================ */}
          <TabsContent value="reports" className="space-y-6">
            <Card className="bg-slate-800/50 border-slate-700">
              <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                  <FileText className="w-5 h-5 text-amber-400" />
                  Forensics Report Generator
                </CardTitle>
                <CardDescription className="text-slate-400">
                  Generate comprehensive blockchain forensics reports for investigation
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div className="md:col-span-2">
                    <label className="text-sm text-slate-400 mb-2 block">Target Address</label>
                    <Input
                      placeholder="Enter wallet address to investigate..."
                      value={forensicsAddress}
                      onChange={(e) => setForensicsAddress(e.target.value)}
                      className="bg-slate-700/50 border-slate-600 text-white placeholder:text-slate-500"
                    />
                  </div>
                  <div>
                    <label className="text-sm text-slate-400 mb-2 block">Report Scope</label>
                    <Select value={forensicsScope} onValueChange={setForensicsScope}>
                      <SelectTrigger className="bg-slate-700/50 border-slate-600 text-white">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent className="bg-slate-700 border-slate-600">
                        <SelectItem value="basic">Basic Analysis</SelectItem>
                        <SelectItem value="standard">Standard (Recommended)</SelectItem>
                        <SelectItem value="comprehensive">Comprehensive</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                
                <Button 
                  onClick={handleGenerateReport}
                  disabled={isGeneratingReport || !forensicsAddress}
                  className="bg-amber-600 hover:bg-amber-700 text-white"
                >
                  {isGeneratingReport ? (
                    <>
                      <Activity className="w-4 h-4 mr-2 animate-spin" />
                      Generating Report...
                    </>
                  ) : (
                    <>
                      <FileText className="w-4 h-4 mr-2" />
                      Generate Forensics Report
                    </>
                  )}
                </Button>

                {forensicsReport && (
                  <div className="mt-6 space-y-6">
                    {/* Report Header */}
                    <Card className="bg-gradient-to-r from-amber-900/30 to-orange-900/30 border-amber-700/50">
                      <CardContent className="pt-6">
                        <div className="flex items-center justify-between">
                          <div>
                            <p className="text-sm text-amber-400">Report ID</p>
                            <p className="font-mono text-white">{forensicsReport.reportId}</p>
                          </div>
                          <div className="text-right">
                            <p className="text-sm text-amber-400">Classification</p>
                            <Badge 
                              variant="outline"
                              className={
                                forensicsReport.classification === 'Critical' ? 'border-red-500 text-red-400 bg-red-900/20' :
                                forensicsReport.classification === 'High-Risk' ? 'border-orange-500 text-orange-400 bg-orange-900/20' :
                                forensicsReport.classification === 'Suspicious' ? 'border-yellow-500 text-yellow-400 bg-yellow-900/20' :
                                'border-green-500 text-green-400 bg-green-900/20'
                              }
                            >
                              {forensicsReport.classification.toUpperCase()}
                            </Badge>
                          </div>
                          <div className="text-right">
                            <p className="text-sm text-amber-400">Confidence</p>
                            <p className="font-bold text-white">{(forensicsReport.confidence * 100).toFixed(0)}%</p>
                          </div>
                        </div>
                        
                        <Separator className="my-4 bg-amber-700/30" />
                        
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                          <div>
                            <p className="text-slate-400">Target Address</p>
                            <p className="font-mono text-white text-xs truncate">{forensicsReport.targetAddress}</p>
                          </div>
                          <div>
                            <p className="text-slate-400">Scope</p>
                            <p className="text-white capitalize">{forensicsReport.scope}</p>
                          </div>
                          <div>
                            <p className="text-slate-400">Generated</p>
                            <p className="text-white">{formatDate(forensicsReport.generatedAt)}</p>
                          </div>
                          <div>
                            <p className="text-slate-400">Next Review</p>
                            <p className="text-white">{formatDate(forensicsReport.summary.nextReviewDate)}</p>
                          </div>
                        </div>
                      </CardContent>
                    </Card>

                    {/* Summary Stats */}
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4 text-center">
                          <p className="text-2xl font-bold text-white">{forensicsReport.summary.totalFindings}</p>
                          <p className="text-xs text-slate-400">Total Findings</p>
                        </CardContent>
                      </Card>
                      <Card className="bg-red-900/30 border-red-700/50">
                        <CardContent className="pt-4 text-center">
                          <p className="text-2xl font-bold text-red-400">{forensicsReport.summary.criticalFindings}</p>
                          <p className="text-xs text-red-400">Critical Issues</p>
                        </CardContent>
                      </Card>
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4 text-center">
                          <p className="text-2xl font-bold text-cyan-400">{forensicsReport.sections.length}</p>
                          <p className="text-xs text-slate-400">Report Sections</p>
                        </CardContent>
                      </Card>
                      <Card className="bg-slate-700/50 border-slate-600">
                        <CardContent className="pt-4 text-center">
                          <CheckCircle2 className="w-8 h-8 mx-auto text-emerald-400 mb-1" />
                          <p className="text-xs text-slate-400">Status</p>
                        </CardContent>
                      </Card>
                    </div>

                    {/* Report Sections */}
                    <div className="space-y-4">
                      {forensicsReport.sections.map((section: any, idx: number) => (
                        <Card key={idx} className={`bg-slate-700/50 border-slate-600 ${
                          section.priority === 'critical' ? 'ring-1 ring-red-500/50' : ''
                        }`}>
                          <CardHeader className="pb-3">
                            <div className="flex items-center justify-between">
                              <CardTitle className="text-sm text-white flex items-center gap-2">
                                <span className={`w-2 h-2 rounded-full ${
                                  section.priority === 'critical' ? 'bg-red-500' :
                                  section.priority === 'high' ? 'bg-orange-500' :
                                  section.priority === 'medium' ? 'bg-yellow-500' :
                                  'bg-slate-500'
                                }`}></span>
                                Section {idx + 1}: {section.title}
                              </CardTitle>
                              <Badge 
                                variant="outline"
                                className={
                                  section.priority === 'critical' ? 'border-red-500 text-red-400' :
                                  section.priority === 'high' ? 'border-orange-500 text-orange-400' :
                                  section.priority === 'medium' ? 'border-yellow-500 text-yellow-400' :
                                  'border-slate-500 text-slate-400'
                                }
                              >
                                {section.priority}
                              </Badge>
                            </div>
                          </CardHeader>
                          <CardContent>
                            <p className="text-sm text-slate-300 mb-3">{section.content}</p>
                            
                            {section.findings && section.findings.length > 0 && (
                              <ul className="list-disc list-inside space-y-1 text-sm text-slate-400">
                                {section.findings.map((finding: string, fIdx: number) => (
                                  <li key={fIdx}>{finding}</li>
                                ))}
                              </ul>
                            )}
                            
                            {section.recommendations && (
                              <div className="mt-3 p-3 bg-amber-900/20 rounded border border-amber-700/30">
                                <p className="text-xs text-amber-400 font-medium mb-1">Recommendations:</p>
                                <ul className="list-disc list-inside text-xs text-amber-200/70">
                                  {section.recommendations.map((rec: string, rIdx: number) => (
                                    <li key={rIdx}>{rec}</li>
                                  ))}
                                </ul>
                              </div>
                            )}
                          </CardContent>
                        </Card>
                      ))}
                    </div>

                    {/* Recommendations Summary */}
                    {forensicsReport.summary.recommendations && forensicsReport.summary.recommendations.length > 0 && (
                      <Card className="bg-emerald-900/20 border-emerald-700/50">
                        <CardHeader>
                          <CardTitle className="text-sm text-emerald-400 flex items-center gap-2">
                            <CheckCircle2 className="w-4 h-4" />
                            Investigation Recommendations
                          </CardTitle>
                        </CardHeader>
                        <CardContent>
                          <ul className="space-y-2">
                            {forensicsReport.summary.recommendations.map((rec: string, i: number) => (
                              <li key={i} className="flex items-start gap-2 text-sm text-emerald-200/80">
                                <ArrowRightLeft className="w-4 h-4 mt-0.5 shrink-0" />
                                {rec}
                              </li>
                            ))}
                          </ul>
                        </CardContent>
                      </Card>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>

        {/* Footer Info */}
        <div className="mt-8 text-center text-slate-500 text-sm">
          <p>SECURITI Crypto Wallet Tracker v1.0 | Blockchain Analysis & Forensics Platform</p>
          <p className="mt-1">All data is simulated for demonstration purposes</p>
        </div>
      </div>
    </div>
  );
}