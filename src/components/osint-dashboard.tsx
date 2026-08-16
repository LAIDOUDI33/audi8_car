'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { 
  Search, User, Mail, Globe, Image, Smartphone, Footprints, 
  Shield, AlertTriangle, CheckCircle2, XCircle, Loader2,
  ExternalLink, Copy, Download, RefreshCw, Radar, Eye,
  Camera, Hash, Link2, MapPin, Clock, Target, Database
} from 'lucide-react';

// Types
interface PlatformResult {
  platform: string;
  url: string;
  found: boolean;
  category?: string;
}

interface EmailIntel {
  email: string;
  domain: string;
  breaches: Array<{ name: string; date: string; compromisedData: string[] }>;
  socialProfiles: Array<{ platform: string; url: string; found: boolean }>;
  domainInfo: {
    nameservers: string[];
    subdomains: string[];
    technologies: string[];
  };
  reputation: string;
  riskScore: number;
}

interface DomainRecon {
  domain: string;
  hosts: Array<{ ip: string; hostname: string }>;
  emails: string[];
  urls: string[];
  subdomains: string[];
  ports: Array<{ port: number; service: string }>;
  technologies: string[];
}

interface ImageAnalysis {
  format: string;
  exif: Record<string, any>;
  gps?: { latitude: number; longitude: number };
  camera?: string;
  risks: string[];
}

interface FootprintEntry {
  type: string;
  value: string;
  sources: Array<{
    platform: string;
    url: string;
    found: boolean;
    confidence: number;
  }>;
  aggregatedRisk: string;
}

// OSINT Dashboard Component
export function OSINTDashboard() {
  const [activeTab, setActiveTab] = useState('username');
  
  // Username search state
  const [username, setUsername] = useState('');
  const [usernameResults, setUsernameResults] = useState<PlatformResult[] | null>(null);
  const [usernameStats, setUsernameStats] = useState({ total: 0, found: 0 });
  const [searchingUsername, setSearchingUsername] = useState(false);
  
  // Email intelligence state
  const [email, setEmail] = useState('');
  const [emailResults, setEmailResults] = useState<EmailIntel | null>(null);
  const [searchingEmail, setSearchingEmail] = useState(false);
  
  // Domain recon state
  const [domain, setDomain] = useState('');
  const [domainResults, setDomainResults] = useState<DomainRecon | null>(null);
  const [searchingDomain, setSearchingDomain] = useState(false);
  
  // Image analysis state
  const [imageUrl, setImageUrl] = useState('');
  const [imageResults, setImageResults] = useState<ImageAnalysis | null>(null);
  const [analyzingImage, setAnalyzingImage] = useState(false);
  
  // Digital footprint state
  const [footprintTarget, setFootprintTarget] = useState('');
  const [footprintResults, setFootprintResults] = useState<FootprintEntry[] | null>(null);
  const [scanningFootprint, setScanningFootprint] = useState(false);
  
  // Phone lookup state
  const [phone, setPhone] = useState('');
  const [phoneResults, setPhoneResults] = useState<any>(null);
  const [lookingUpPhone, setLookingUpPhone] = useState(false);

  // API call helper
  const callOSINTAPI = async (endpoint: string, data: any) => {
    const response = await fetch(`/api/tools/osint-module/execute?XTransformPort=3103`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ endpoint, ...data })
    });
    return response.json();
  };

  // Direct API call to OSINT module
  const callOSINTDirect = async (path: string, data: any) => {
    const response = await fetch(`/?XTransformPort=3103${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    });
    return response.json();
  };

  // Username search handler
  const handleUsernameSearch = async () => {
    if (!username.trim()) return;
    setSearchingUsername(true);
    try {
      const result = await callOSINTDirect('/api/username', { username: username.trim() });
      if (result.success !== false) {
        setUsernameResults(result.results || []);
        setUsernameStats({ total: result.totalChecked || 0, found: result.found || 0 });
      }
    } catch (error) {
      console.error('Username search error:', error);
    }
    setSearchingUsername(false);
  };

  // Email intelligence handler
  const handleEmailSearch = async () => {
    if (!email.trim() || !email.includes('@')) return;
    setSearchingEmail(true);
    try {
      const result = await callOSINTDirect('/api/email', { email: email.trim() });
      if (result.success) {
        setEmailResults(result.data);
      }
    } catch (error) {
      console.error('Email search error:', error);
    }
    setSearchingEmail(false);
  };

  // Domain recon handler
  const handleDomainRecon = async () => {
    if (!domain.trim()) return;
    setSearchingDomain(true);
    try {
      const result = await callOSINTDirect('/api/domain', { domain: domain.trim() });
      if (result.success) {
        setDomainResults(result.data);
      }
    } catch (error) {
      console.error('Domain recon error:', error);
    }
    setSearchingDomain(false);
  };

  // Image analysis handler
  const handleImageAnalysis = async () => {
    if (!imageUrl.trim()) return;
    setAnalyzingImage(true);
    try {
      const result = await callOSINTDirect('/api/image', { imageUrl: imageUrl.trim() });
      if (result.success) {
        setImageResults(result.data);
      }
    } catch (error) {
      console.error('Image analysis error:', error);
    }
    setAnalyzingImage(false);
  };

  // Digital footprint handler
  const handleFootprintScan = async () => {
    if (!footprintTarget.trim()) return;
    setScanningFootprint(true);
    try {
      const result = await callOSINTDirect('/api/footprint', { target: footprintTarget.trim() });
      if (result.success) {
        setFootprintResults(result.data);
      }
    } catch (error) {
      console.error('Footprint scan error:', error);
    }
    setScanningFootprint(false);
  };

  // Phone lookup handler
  const handlePhoneLookup = async () => {
    if (!phone.trim()) return;
    setLookingUpPhone(true);
    try {
      const result = await callOSINTDirect('/api/phone', { phone: phone.trim() });
      if (result.success) {
        setPhoneResults(result.data);
      }
    } catch (error) {
      console.error('Phone lookup error:', error);
    }
    setLookingUpPhone(false);
  };

  // Risk color helper
  const getRiskColor = (risk: string) => {
    switch (risk?.toLowerCase()) {
      case 'low':
      case 'high': return 'bg-green-500/20 text-green-400 border-green-500/30';
      case 'medium': return 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30';
      case 'critical':
      case 'high': return 'bg-red-500/20 text-red-400 border-red-500/30';
      default: return 'bg-gray-500/20 text-gray-400 border-gray-500/30';
    }
  };

  // Copy to clipboard
  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-3 bg-gradient-to-br from-purple-600 to-indigo-600 rounded-xl shadow-lg shadow-purple-500/20">
            <Radar className="w-7 h-7 text-white" />
          </div>
          <div>
            <h2 className="text-2xl font-bold text-white">OSINT Module</h2>
            <p className="text-gray-400 text-sm">Strix-Inspired Open Source Intelligence</p>
          </div>
        </div>
        <Badge variant="outline" className="border-purple-500/50 text-purple-400 bg-purple-500/10">
          <Eye className="w-3 h-3 mr-1" /> Real-Time Intelligence
        </Badge>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <TabsList className="grid w-full grid-cols-6 bg-black/40 border border-white/10">
          <TabsTrigger value="username" className="data-[state=active]:bg-purple-600/30 data-[state=active]:text-purple-400">
            <User className="w-4 h-4 mr-1" /> Username
          </TabsTrigger>
          <TabsTrigger value="email" className="data-[state=active]:bg-blue-600/30 data-[state=active]:text-blue-400">
            <Mail className="w-4 h-4 mr-1" /> Email
          </TabsTrigger>
          <TabsTrigger value="domain" className="data-[state=active]:bg-green-600/30 data-[state=active]:text-green-400">
            <Globe className="w-4 h-4 mr-1" /> Domain
          </TabsTrigger>
          <TabsTrigger value="image" className="data-[state=active]:bg-pink-600/30 data-[state=active]:text-pink-400">
            <Image className="w-4 h-4 mr-1" /> Image
          </TabsTrigger>
          <TabsTrigger value="footprint" className="data-[state=active]:bg-orange-600/30 data-[state=active]:text-orange-400">
            <Footprints className="w-4 h-4 mr-1" /> Footprint
          </TabsTrigger>
          <TabsTrigger value="phone" className="data-[state=active]:bg-cyan-600/30 data-[state=active]:text-cyan-400">
            <Smartphone className="w-4 h-4 mr-1" /> Phone
          </TabsTrigger>
        </TabsList>

        {/* USERNAME ENUMERATION TAB */}
        <TabsContent value="username" className="mt-6 space-y-6">
          <Card className="bg-gradient-to-br from-slate-900/90 to-slate-800/90 border-purple-500/20 backdrop-blur-xl">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Search className="w-5 h-5 text-purple-400" />
                Username Enumeration (Sherlock-style)
              </CardTitle>
              <CardDescription className="text-gray-400">
                Search across 100+ social media platforms and websites for username existence
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-3">
                <Input
                  placeholder="Enter username to search..."
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleUsernameSearch()}
                  className="flex-1 bg-black/30 border-white/10 text-white placeholder:text-gray-500"
                />
                <Button 
                  onClick={handleUsernameSearch} 
                  disabled={searchingUsername || !username.trim()}
                  className="bg-purple-600 hover:bg-purple-700 text-white px-8"
                >
                  {searchingUsername ? (
                    <><Loader2 className="w-4 h-4 mr-2 animate-spin" /> Searching...</>
                  ) : (
                    <><Search className="w-4 h-4 mr-2" /> Hunt</>
                  )}
                </Button>
              </div>

              {/* Stats */}
              {usernameResults && (
                <div className="grid grid-cols-3 gap-4">
                  <div className="bg-black/30 rounded-lg p-4 text-center border border-white/5">
                    <div className="text-3xl font-bold text-white">{usernameStats.total}</div>
                    <div className="text-xs text-gray-400 mt-1">Platforms Checked</div>
                  </div>
                  <div className="bg-green-500/10 rounded-lg p-4 text-center border border-green-500/20">
                    <div className="text-3xl font-bold text-green-400">{usernameStats.found}</div>
                    <div className="text-xs text-gray-400 mt-1">Profiles Found</div>
                  </div>
                  <div className="bg-red-500/10 rounded-lg p-4 text-center border border-red-500/20">
                    <div className="text-3xl font-bold text-red-400">{usernameStats.total - usernameStats.found}</div>
                    <div className="text-xs text-gray-400 mt-1">Not Found</div>
                  </div>
                </div>
              )}

              {/* Results Grid */}
              {usernameResults && (
                <div className="max-h-96 overflow-y-auto space-y-2 custom-scrollbar">
                  {usernameResults.map((result, idx) => (
                    <div 
                      key={idx}
                      className={`flex items-center justify-between p-3 rounded-lg border ${
                        result.found 
                          ? 'bg-green-500/5 border-green-500/20' 
                          : 'bg-black/20 border-white/5 opacity-60'
                      }`}
                    >
                      <div className="flex items-center gap-3">
                        {result.found ? (
                          <CheckCircle2 className="w-5 h-5 text-green-400" />
                        ) : (
                          <XCircle className="w-5 h-5 text-gray-500" />
                        )}
                        <span className="text-white font-medium">{result.platform}</span>
                        {result.category && (
                          <Badge variant="outline" className="text-xs border-white/10 text-gray-400">
                            {result.category}
                          </Badge>
                        )}
                      </div>
                      {result.found && (
                        <a 
                          href={result.url} 
                          target="_blank" 
                          rel="noopener noreferrer"
                          className="text-purple-400 hover:text-purple-300 flex items-center gap-1 text-sm"
                        >
                          View <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        /* EMAIL INTELLIGENCE TAB */
        <TabsContent value="email" className="mt-6 space-y-6">
          <Card className="bg-gradient-to-br from-slate-900/90 to-slate-800/90 border-blue-500/20 backdrop-blur-xl">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Mail className="w-5 h-5 text-blue-400" />
                Email Intelligence
              </CardTitle>
              <CardDescription className="text-gray-400">
                Comprehensive email reconnaissance including breach check, social profiles, and domain info
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-3">
                <Input
                  placeholder="Enter email address..."
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleEmailSearch()}
                  className="flex-1 bg-black/30 border-white/10 text-white placeholder:text-gray-500"
                  type="email"
                />
                <Button 
                  onClick={handleEmailSearch} 
                  disabled={searchingEmail || !email.includes('@')}
                  className="bg-blue-600 hover:bg-blue-700 text-white px-8"
                >
                  {searchingEmail ? (
                    <><Loader2 className="w-4 h-4 mr-2 animate-spin" /> Analyzing...</>
                  ) : (
                    <><Database className="w-4 h-4 mr-2" /> Analyze</>
                  )}
                </Button>
              </div>

              {emailResults && (
                <div className="space-y-6">
                  {/* Overview Cards */}
                  <div className="grid grid-cols-4 gap-4">
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <div className="flex items-center gap-2 mb-2">
                        <Shield className="w-4 h-4 text-blue-400" />
                        <span className="text-xs text-gray-400">Reputation</span>
                      </div>
                      <div className={`text-lg font-bold capitalize ${
                        emailResults.reputation === 'high' ? 'text-green-400' :
                        emailResults.reputation === 'medium' ? 'text-yellow-400' :
                        emailResults.reputation === 'low' ? 'text-red-400' : 'text-gray-400'
                      }`}>
                        {emailResults.reputation}
                      </div>
                    </div>
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <div className="flex items-center gap-2 mb-2">
                        <AlertTriangle className="w-4 h-4 text-yellow-400" />
                        <span className="text-xs text-gray-400">Risk Score</span>
                      </div>
                      <div className={`text-lg font-bold ${
                        emailResults.riskScore > 50 ? 'text-red-400' :
                        emailResults.riskScore > 25 ? 'text-yellow-400' : 'text-green-400'
                      }`}>
                        {emailResults.riskScore}/100
                      </div>
                    </div>
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <div className="flex items-center gap-2 mb-2">
                        <Hash className="w-4 h-4 text-red-400" />
                        <span className="text-xs text-gray-400">Breaches</span>
                      </div>
                      <div className="text-lg font-bold text-red-400">
                        {emailResults.breaches.length}
                      </div>
                    </div>
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <div className="flex items-center gap-2 mb-2">
                        <Link2 className="w-4 h-4 text-purple-400" />
                        <span className="text-xs text-gray-400">Social Profiles</span>
                      </div>
                      <div className="text-lg font-bold text-purple-400">
                        {emailResults.socialProfiles.length}
                      </div>
                    </div>
                  </div>

                  {/* Breach Data */}
                  {emailResults.breaches.length > 0 && (
                    <div className="bg-red-500/5 border border-red-500/20 rounded-lg p-4">
                      <h4 className="text-red-400 font-semibold mb-3 flex items-center gap-2">
                        <AlertTriangle className="w-4 h-4" /> Known Breach Exposure
                      </h4>
                      <div className="grid gap-2">
                        {emailResults.breaches.map((breach, idx) => (
                          <div key={idx} className="flex items-center justify-between bg-black/30 rounded p-3">
                            <div>
                              <span className="text-white font-medium">{breach.name}</span>
                              <span className="text-gray-400 text-sm ml-2">{breach.date}</span>
                            </div>
                            <div className="flex gap-1">
                              {breach.compromisedData.map((data, i) => (
                                <Badge key={i} variant="outline" className="text-xs border-red-500/30 text-red-400">
                                  {data}
                                </Badge>
                              ))}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Domain Info */}
                  {(emailResults.domainInfo.subdomains.length > 0 || emailResults.domainInfo.technologies.length > 0) && (
                    <div className="grid grid-cols-2 gap-4">
                      {emailResults.domainInfo.subdomains.length > 0 && (
                        <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                          <h4 className="text-white font-medium mb-2 flex items-center gap-2">
                            <Globe className="w-4 h-4 text-green-400" /> Subdomains
                          </h4>
                          <div className="flex flex-wrap gap-1 max-h-32 overflow-y-auto">
                            {emailResults.domainInfo.subdomains.slice(0, 15).map((sub, i) => (
                              <Badge key={i} variant="outline" className="text-xs border-green-500/30 text-green-400">
                                {sub}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      )}
                      {emailResults.domainInfo.technologies.length > 0 && (
                        <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                          <h4 className="text-white font-medium mb-2 flex items-center gap-2">
                            <Database className="w-4 h-4 text-blue-400" /> Technologies
                          </h4>
                          <div className="flex flex-wrap gap-1">
                            {emailResults.domainInfo.technologies.map((tech, i) => (
                              <Badge key={i} variant="outline" className="text-xs border-blue-500/30 text-blue-400">
                                {tech}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Social Profiles */}
                  {emailResults.socialProfiles.length > 0 && (
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <h4 className="text-white font-medium mb-3 flex items-center gap-2">
                        <User className="w-4 h-4 text-purple-400" /> Associated Social Profiles
                      </h4>
                      <div className="space-y-2">
                        {emailResults.socialProfiles.map((profile, i) => (
                          <a 
                            key={i}
                            href={profile.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="flex items-center justify-between p-2 rounded bg-white/5 hover:bg-white/10 transition-colors"
                          >
                            <span className="text-white">{profile.platform}</span>
                            <ExternalLink className="w-4 h-4 text-gray-400" />
                          </a>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        /* DOMAIN RECONNAISSANCE TAB */
        <TabsContent value="domain" className="mt-6 space-y-6">
          <Card className="bg-gradient-to-br from-slate-900/90 to-slate-800/90 border-green-500/20 backdrop-blur-xl">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Globe className="w-5 h-5 text-green-400" />
                Domain Reconnaissance (theHarvester-style)
              </CardTitle>
              <CardDescription className="text-gray-400">
                Comprehensive domain intelligence gathering - emails, subdomains, URLs, technologies
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-3">
                <Input
                  placeholder="Enter domain (example.com)..."
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleDomainRecon()}
                  className="flex-1 bg-black/30 border-white/10 text-white placeholder:text-gray-500"
                />
                <Button 
                  onClick={handleDomainRecon} 
                  disabled={searchingDomain || !domain.trim()}
                  className="bg-green-600 hover:bg-green-700 text-white px-8"
                >
                  {searchingDomain ? (
                    <><Loader2 className="w-4 h-4 mr-2 animate-spin" /> Scanning...</>
                  ) : (
                    <><Radar className="w-4 h-4 mr-2" /> Recon</>
                  )}
                </Button>
              </div>

              {domainResults && (
                <div className="space-y-6">
                  {/* Stats Row */}
                  <div className="grid grid-cols-5 gap-3">
                    <div className="bg-black/30 rounded-lg p-3 text-center border border-white/5">
                      <div className="text-2xl font-bold text-green-400">{domainResults.emails.length}</div>
                      <div className="text-xs text-gray-400">Emails</div>
                    </div>
                    <div className="bg-black/30 rounded-lg p-3 text-center border border-white/5">
                      <div className="text-2xl font-bold text-blue-400">{domainResults.subdomains.length}</div>
                      <div className="text-xs text-gray-400">Subdomains</div>
                    </div>
                    <div className="bg-black/30 rounded-lg p-3 text-center border border-white/5">
                      <div className="text-2xl font-bold text-purple-400">{domainResults.urls.length}</div>
                      <div className="text-xs text-gray-400">URLs</div>
                    </div>
                    <div className="bg-black/30 rounded-lg p-3 text-center border border-white/5">
                      <div className="text-2xl font-bold text-orange-400">{domainResults.hosts.length}</div>
                      <div className="text-xs text-gray-400">Hosts</div>
                    </div>
                    <div className="bg-black/30 rounded-lg p-3 text-center border border-white/5">
                      <div className="text-2xl font-bold text-pink-400">{domainResults.technologies.length}</div>
                      <div className="text-xs text-gray-400">Techs</div>
                    </div>
                  </div>

                  {/* Emails */}
                  {domainResults.emails.length > 0 && (
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <h4 className="text-white font-medium mb-3 flex items-center gap-2">
                        <Mail className="w-4 h-4 text-blue-400" /> Discovered Emails ({domainResults.emails.length})
                      </h4>
                      <div className="flex flex-wrap gap-2 max-h-40 overflow-y-auto">
                        {domainResults.emails.map((email, i) => (
                          <Badge 
                            key={i} 
                            variant="outline" 
                            className="cursor-pointer border-blue-500/30 text-blue-400 hover:bg-blue-500/10"
                            onClick={() => copyToClipboard(email)}
                          >
                            {email} <Copy className="w-3 h-3 ml-1" />
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Subdomains */}
                  {domainResults.subdomains.length > 0 && (
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <h4 className="text-white font-medium mb-3 flex items-center gap-2">
                        <Globe className="w-4 h-4 text-green-400" /> Discovered Subdomains ({domainResults.subdomains.length})
                      </h4>
                      <div className="grid grid-cols-3 gap-2 max-h-48 overflow-y-auto">
                        {domainResults.subdomains.map((sub, i) => (
                          <div 
                            key={i} 
                            className="flex items-center justify-between p-2 rounded bg-white/5 text-sm cursor-pointer hover:bg-white/10"
                            onClick={() => copyToClipboard(sub)}
                          >
                            <span className="text-green-400 truncate">{sub}</span>
                            <Copy className="w-3 h-3 text-gray-500 flex-shrink-0" />
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Technologies */}
                  {domainResults.technologies.length > 0 && (
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <h4 className="text-white font-medium mb-3 flex items-center gap-2">
                        <Database className="w-4 h-4 text-pink-400" /> Detected Technologies
                      </h4>
                      <div className="flex flex-wrap gap-2">
                        {domainResults.technologies.map((tech, i) => (
                          <Badge key={i} className="bg-pink-500/20 text-pink-400 border-pink-500/30">
                            {tech}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Ports */}
                  <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                    <h4 className="text-white font-medium mb-3 flex items-center gap-2">
                      <Target className="w-4 h-4 text-orange-400" /> Common Ports
                    </h4>
                    <div className="grid grid-cols-4 gap-2">
                      {domainResults.ports.slice(0, 12).map((port, i) => (
                        <div key={i} className="flex items-center gap-2 p-2 rounded bg-white/5">
                          <span className="text-orange-400 font-mono text-sm">{port.port}</span>
                          <span className="text-gray-400 text-xs">{port.service}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        /* IMAGE INTELLIGENCE TAB */
        <TabsContent value="image" className="mt-6 space-y-6">
          <Card className="bg-gradient-to-br from-slate-900/90 to-slate-800/90 border-pink-500/20 backdrop-blur-xl">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Camera className="w-5 h-5 text-pink-400" />
                Image Intelligence (Strix-style)
              </CardTitle>
              <CardDescription className="text-gray-400">
                Extract metadata, detect GPS location, reverse image search, identify risks
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-3">
                <Input
                  placeholder="Enter image URL..."
                  value={imageUrl}
                  onChange={(e) => setImageUrl(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleImageAnalysis()}
                  className="flex-1 bg-black/30 border-white/10 text-white placeholder:text-gray-500"
                />
                <Button 
                  onClick={handleImageAnalysis} 
                  disabled={analyzingImage || !imageUrl.trim()}
                  className="bg-pink-600 hover:bg-pink-700 text-white px-8"
                >
                  {analyzingImage ? (
                    <><Loader2 className="w-4 h-4 mr-2 animate-spin" /> Analyzing...</>
                  ) : (
                    <><Image className="w-4 h-4 mr-2" /> Analyze</>
                  )}
                </Button>
              </div>

              {imageResults && (
                <div className="space-y-6">
                  {/* Image Preview & Basic Info */}
                  <div className="grid grid-cols-2 gap-4">
                    <div className="bg-black/30 rounded-lg overflow-hidden border border-white/5">
                      {imageUrl && (
                        <img 
                          src={imageUrl} 
                          alt="Analyzed" 
                          className="w-full h-48 object-cover"
                          onError={(e) => (e.target as HTMLImageElement).style.display = 'none'}
                        />
                      )}
                    </div>
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5 space-y-3">
                      <div>
                        <span className="text-gray-400 text-xs">Format</span>
                        <div className="text-white font-medium">{imageResults.format.toUpperCase()}</div>
                      </div>
                      {imageResults.camera && (
                        <div>
                          <span className="text-gray-400 text-xs">Camera/Device</span>
                          <div className="text-white font-medium">{imageResults.camera}</div>
                        </div>
                      )}
                      {imageResults.gps && (
                        <div>
                          <span className="text-gray-400 text-xs flex items-center gap-1">
                            <MapPin className="w-3 h-3" /> GPS Location
                          </span>
                          <div className="text-red-400 font-mono text-sm">
                            {imageResults.gps.latitude.toFixed(4)}, {imageResults.gps.longitude.toFixed(4)}
                          </div>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Risk Indicators */}
                  {imageResults.risks.length > 0 && (
                    <div className={`${imageResults.risks.includes('GPS_EXIF_DATA') || imageResults.risks.includes('HIGH_PUBLIC_EXPOSURE') ? 'bg-red-500/10 border-red-500/20' : 'bg-yellow-500/10 border-yellow-500/20'} rounded-lg p-4 border`}>
                      <h4 className={`font-semibold mb-3 flex items-center gap-2 ${imageResults.risks.some(r => r.includes('GPS') || r.includes('HIGH')) ? 'text-red-400' : 'text-yellow-400'}`}>
                        <AlertTriangle className="w-4 h-4" /> Risk Indicators ({imageResults.risks.length})
                      </h4>
                      <div className="flex flex-wrap gap-2">
                        {imageResults.risks.map((risk, i) => (
                          <Badge 
                            key={i} 
                            className={
                              risk.includes('GPS') ? 'bg-red-500/20 text-red-400 border-red-500/30' :
                              risk.includes('HIGH') ? 'bg-red-500/20 text-red-400 border-red-500/30' :
                              'bg-yellow-500/20 text-yellow-400 border-yellow-500/30'
                            }
                          >
                            {risk.replace(/_/g, ' ')}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Reverse Image Matches */}
                  {imageResults.exif?.sources && imageResults.exif.sources.length > 0 && (
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <h4 className="text-white font-medium mb-3 flex items-center gap-2">
                        <Search className="w-4 h-4 text-purple-400" /> Reverse Image Matches ({imageResults.exif.sources.length})
                      </h4>
                      <div className="space-y-2 max-h-48 overflow-y-auto">
                        {imageResults.exif.sources.slice(0, 10).map((source: any, i: number) => (
                          <a 
                            key={i}
                            href={source.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="flex items-start gap-3 p-2 rounded bg-white/5 hover:bg-white/10 transition-colors"
                          >
                            <ExternalLink className="w-4 h-4 text-gray-400 mt-0.5 flex-shrink-0" />
                            <div className="min-w-0">
                              <div className="text-white text-sm truncate">{source.title}</div>
                              <div className="text-gray-500 text-xs truncate">{source.snippet}</div>
                            </div>
                          </a>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        /* DIGITAL FOOTPRINT TAB */
        <TabsContent value="footprint" className="mt-6 space-y-6">
          <Card className="bg-gradient-to-br from-slate-900/90 to-slate-800/90 border-orange-500/20 backdrop-blur-xl">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Footprints className="w-5 h-5 text-orange-400" />
                Digital Footprint Aggregator
              </CardTitle>
              <CardDescription className="text-gray-400">
                Complete digital presence aggregation - works with usernames, emails, domains, IPs, phones
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-3">
                <Input
                  placeholder="Enter target (username, email, domain, IP, or phone)..."
                  value={footprintTarget}
                  onChange={(e) => setFootprintTarget(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleFootprintScan()}
                  className="flex-1 bg-black/30 border-white/10 text-white placeholder:text-gray-500"
                />
                <Button 
                  onClick={handleFootprintScan} 
                  disabled={scanningFootprint || !footprintTarget.trim()}
                  className="bg-orange-600 hover:bg-orange-700 text-white px-8"
                >
                  {scanningFootprint ? (
                    <><Loader2 className="w-4 h-4 mr-2 animate-spin" /> Scanning...</>
                  ) : (
                    <><Footprints className="w-4 h-4 mr-2" /> Trace</>
                  )}
                </Button>
              </div>

              {footprintResults && (
                <div className="space-y-4">
                  {footprintResults.map((entry, idx) => (
                    <div key={idx} className={`rounded-lg p-4 border ${getRiskColor(entry.aggregatedRisk)}`}>
                      <div className="flex items-center justify-between mb-3">
                        <div className="flex items-center gap-3">
                          <Badge className="capitalize">
                            {entry.type === 'email' ? <Mail className="w-3 h-3 mr-1" /> :
                             entry.type === 'domain' ? <Globe className="w-3 h-3 mr-1" /> :
                             entry.type === 'ip' ? <Target className="w-3 h-3 mr-1" /> :
                             entry.type === 'phone' ? <Smartphone className="w-3 h-3 mr-1" /> :
                             <User className="w-3 h-3 mr-1" />}
                            {entry.type}
                          </Badge>
                          <span className="text-white font-mono">{entry.value}</span>
                        </div>
                        <Badge variant="outline" className={getRiskColor(entry.aggregatedRisk)}>
                          Risk: {entry.aggregatedRisk}
                        </Badge>
                      </div>
                      
                      <div className="space-y-2 max-h-40 overflow-y-auto">
                        {entry.sources.slice(0, 10).map((source, i) => (
                          <div key={i} className="flex items-center justify-between text-sm bg-black/20 rounded p-2">
                            <div className="flex items-center gap-2">
                              <CheckCircle2 className={`w-4 h-4 ${source.found ? 'text-green-400' : 'text-gray-500'}`} />
                              <span className="text-gray-300">{source.platform}</span>
                              <span className="text-gray-500 text-xs">({source.confidence}% confidence)</span>
                            </div>
                            {source.url && (
                              <a href={source.url} target="_blank" rel="noopener noreferrer" className="text-purple-400 hover:text-purple-300">
                                <ExternalLink className="w-3 h-3" />
                              </a>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        /* PHONE LOOKUP TAB */
        <TabsContent value="phone" className="mt-6 space-y-6">
          <Card className="bg-gradient-to-br from-slate-900/90 to-slate-800/90 border-cyan-500/20 backdrop-blur-xl">
            <CardHeader>
              <CardTitle className="text-white flex items-center gap-2">
                <Smartphone className="w-5 h-5 text-cyan-400" />
                Phone Number Lookup
              </CardTitle>
              <CardDescription className="text-gray-400">
                Phone number intelligence - carrier detection, spam reports, social associations
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-3">
                <Input
                  placeholder="Enter phone number (+1-xxx-xxx-xxxx)..."
                  value={phone}
                  onChange={(e) => setPhone(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handlePhoneLookup()}
                  className="flex-1 bg-black/30 border-white/10 text-white placeholder:text-gray-500"
                />
                <Button 
                  onClick={handlePhoneLookup} 
                  disabled={lookingUpPhone || !phone.trim()}
                  className="bg-cyan-600 hover:bg-cyan-700 text-white px-8"
                >
                  {lookingUpPhone ? (
                    <><Loader2 className="w-4 h-4 mr-2 animate-spin" /> Looking up...</>
                  ) : (
                    <><Smartphone className="w-4 h-4 mr-2" /> Lookup</>
                  )}
                </Button>
              </div>

              {phoneResults && (
                <div className="space-y-6">
                  {/* Overview */}
                  <div className="grid grid-cols-4 gap-4">
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <span className="text-gray-400 text-xs">Number</span>
                      <div className="text-white font-mono mt-1">{phoneResults.formatted}</div>
                    </div>
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <span className="text-gray-400 text-xs">Country</span>
                      <div className="text-white mt-1">{phoneResults.country || 'Unknown'}</div>
                    </div>
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <span className="text-gray-400 text-xs">VoIP</span>
                      <div className={phoneResults.isVoip ? 'text-red-400' : 'text-green-400'}>
                        {phoneResults.isVoip ? 'Yes' : 'No'}
                      </div>
                    </div>
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <span className="text-gray-400 text-xs">Risk Score</span>
                      <div className={`font-bold mt-1 ${
                        phoneResults.riskScore > 50 ? 'text-red-400' :
                        phoneResults.riskScore > 25 ? 'text-yellow-400' : 'text-green-400'
                      }`}>
                        {phoneResults.riskScore}/100
                      </div>
                    </div>
                  </div>

                  {/* Associated Data */}
                  {phoneResults.associatedData && phoneResults.associatedData.length > 0 && (
                    <div className="bg-black/30 rounded-lg p-4 border border-white/5">
                      <h4 className="text-white font-medium mb-3 flex items-center gap-2">
                        <Database className="w-4 h-4 text-cyan-400" /> Associated Data ({phoneResults.associatedData.length})
                      </h4>
                      <div className="space-y-2 max-h-64 overflow-y-auto">
                        {phoneResults.associatedData.map((item: any, i: number) => (
                          <div key={i} className={`p-3 rounded-lg border ${
                            item.type === 'spam_report' || item.type === 'breach' 
                              ? 'bg-red-500/5 border-red-500/20' 
                              : 'bg-white/5 border-white/10'
                          }`}>
                            <div className="flex items-center justify-between mb-1">
                              <Badge variant="outline" className={
                                item.type === 'spam_report' ? 'border-red-500/30 text-red-400' :
                                item.type === 'breach' ? 'border-red-500/30 text-red-400' :
                                item.type === 'social_media' ? 'border-purple-500/30 text-purple-400' :
                                'border-cyan-500/30 text-cyan-400'
                              }>
                                {item.type.replace(/_/g, ' ')}
                              </Badge>
                              <span className="text-gray-500 text-xs">{item.source}</span>
                            </div>
                            <p className="text-gray-300 text-sm line-clamp-2">{item.data}</p>
                            {item.url && (
                              <a 
                                href={item.url} 
                                target="_blank" 
                                rel="noopener noreferrer"
                                className="text-cyan-400 text-xs hover:text-cyan-300 inline-flex items-center gap-1 mt-1"
                              >
                                View source <ExternalLink className="w-3 h-3" />
                              </a>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

export default OSINTDashboard;
