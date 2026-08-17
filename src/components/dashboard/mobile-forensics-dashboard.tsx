'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from '@/components/ui/sheet';
import {
  Smartphone,
  MessageSquare,
  Phone,
  Users,
  MapPin,
  Camera,
  Globe,
  Search,
  Clock,
  FileText,
  Hash,
  FolderOpen,
  Download,
  Filter,
  Calendar,
  Image as ImageIcon,
  History,
  Network,
  Shield,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Activity,
  Heart,
  CreditCard,
  Bell,
  AppWindow,
  ExternalLink,
  ChevronRight,
  Upload,
  Lock,
  Unlock,
  Eye,
  EyeOff,
  Copy,
  RefreshCw,
  BarChart3,
  PieChart,
  Target,
  Zap,
  Database,
  Fingerprint
} from 'lucide-react';

// Types
interface ForensicCase {
  id: string;
  caseNumber: string;
  title: string;
  description: string;
  status: 'active' | 'completed' | 'archived' | 'pending';
  priority: 'low' | 'medium' | 'high' | 'critical';
  examiner: string;
  createdAt: string;
  updatedAt: string;
  devices: DeviceInfo[];
  evidenceCount: number;
  tags: string[];
}

interface DeviceInfo {
  id: string;
  type: 'ios' | 'android';
  model: string;
  manufacturer: string;
  serialNumber: string;
  imei: string;
  osVersion: string;
  acquisitionDate: string;
  acquisitionMethod: string;
  hash: { md5: string; sha1: string; sha256: string };
}

interface MessageData {
  id: string;
  type: 'sms' | 'imessage' | 'whatsapp' | 'telegram' | 'signal';
  direction: 'incoming' | 'outgoing';
  contactName: string;
  contactNumber: string;
  content: string;
  timestamp: string;
  isDeleted: boolean;
  attachments: { name: string; type: string; size: number; hash: string }[];
  location?: { latitude: number; longitude: number; accuracy: number; address: string };
}

interface CallLogEntry {
  id: string;
  type: 'incoming' | 'outgoing' | 'missed' | 'voicemail';
  contactName: string;
  phoneNumber: string;
  duration: number;
  timestamp: string;
  isDeleted: boolean;
  location?: { latitude: number; longitude: number; accuracy: number; address: string };
}

interface ContactInfo {
  id: string;
  firstName: string;
  lastName: string;
  phones: { type: string; number: string; isPrimary: boolean }[];
  emails: { type: string; address: string; isPrimary: boolean }[];
  organization: string;
  notes: string;
  photoHash: string;
  lastContacted: string;
  socialProfiles: { platform: string; username: string; profileUrl: string }[];
  relationshipStrength: number;
}

interface PhotoMetadata {
  id: string;
  filename: string;
  path: string;
  size: number;
  takenAt: string;
  exif: {
    cameraMake: string;
    cameraModel: string;
    latitude: number;
    longitude: number;
    altitude: number;
    orientation: number;
    flash: boolean;
    iso: number;
    aperture: string;
    shutterSpeed: string;
    focalLength: number;
    software: string;
    dateTimeOriginal: string;
    gpsDateTime: string;
  };
  hash: { md5: string; sha1: string; sha256: string };
  isDeleted: boolean;
}

interface LocationInfo {
  latitude: number;
  longitude: number;
  accuracy: number;
  address: string;
  timestamp: string;
}

interface AppData {
  id: string;
  packageName: string;
  appName: string;
  version: string;
  installDate: string;
  lastUsed: string;
  usageTime: number;
  permissions: string[];
  dataExtracted: boolean;
  dataSize: number;
  hasSensitiveData: boolean;
}

interface BrowserHistoryEntry {
  id: string;
  url: string;
  title: string;
  visitCount: number;
  lastVisit: string;
  firstVisit: string;
  isBookmarked: boolean;
  faviconUrl: string;
}

interface NotificationEntry {
  id: string;
  appName: string;
  title: string;
  body: string;
  timestamp: string;
  isRead: boolean;
  category: string;
  actionTaken: string | null;
}

interface PaymentTransaction {
  id: string;
  type: 'purchase' | 'transfer' | 'refund' | 'subscription';
  amount: number;
  currency: string;
  merchant: string;
  category: string;
  timestamp: string;
  paymentMethod: string;
  status: 'completed' | 'pending' | 'failed' | 'refunded';
  location?: LocationInfo;
}

interface TimelineEvent {
  id: string;
  timestamp: string;
  type: string;
  summary: string;
  significance: string;
}

interface SearchResultItem {
  id: string;
  category: string;
  type: string;
  context: string;
  timestamp: string;
  relevanceScore: number;
}

// API helper
const API_BASE = '/?XTransformPort=3182';

async function fetchAPI<T>(endpoint: string): Promise<T> {
  const res = await fetch(`${API_BASE}${endpoint}`);
  if (!res.ok) throw new Error(`API Error: ${res.status}`);
  const json = await res.json();
  return json.data as T;
}

// Utility functions
const formatTimestamp = (ts: string) => new Date(ts).toLocaleString();
const formatDuration = (seconds: number) => {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
};
const formatBytes = (bytes: number) => {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
};

const getStatusColor = (status: string) => {
  switch (status) {
    case 'active': return 'bg-green-500';
    case 'completed': return 'bg-blue-500';
    case 'archived': return 'bg-gray-500';
    case 'pending': return 'bg-yellow-500';
    default: return 'bg-gray-500';
  }
};

const getPriorityColor = (priority: string) => {
  switch (priority) {
    case 'critical': return 'destructive';
    case 'high': return 'destructive';
    case 'medium': return 'default';
    case 'low': return 'secondary';
    default: return 'default';
  }
};

const getMessageTypeColor = (type: string) => {
  switch (type) {
    case 'imessage': return 'bg-blue-500';
    case 'whatsapp': return 'bg-green-500';
    case 'telegram': return 'bg-sky-500';
    case 'signal': return 'bg-indigo-500';
    case 'sms': return 'bg-gray-500';
    default: return 'bg-gray-500';
  }
};

const getCallTypeIcon = (type: string) => {
  switch (type) {
    case 'incoming': return <Phone className="h-4 w-4 text-green-500" />;
    case 'outgoing': return <Phone className="h-4 w-4 text-blue-500" />;
    case 'missed': return <Phone className="h-4 w-4 text-red-500" />;
    case 'voicemail': return <Phone className="h-4 w-4 text-orange-500" />;
    default: return <Phone className="h-4 w-4" />;
  }
};

export default function MobileForensicsDashboard() {
  // State management
  const [activeTab, setActiveTab] = useState('overview');
  const [cases, setCases] = useState<ForensicCase[]>([]);
  const [selectedCase, setSelectedCase] = useState<ForensicCase | null>(null);
  const [messages, setMessages] = useState<MessageData[]>([]);
  const [calls, setCalls] = useState<CallLogEntry[]>([]);
  const [contacts, setContacts] = useState<ContactInfo[]>([]);
  const [photos, setPhotos] = useState<PhotoMetadata[]>([]);
  const [locations, setLocations] = useState<LocationInfo[]>([]);
  const [apps, setApps] = useState<AppData[]>([]);
  const [browserHistory, setBrowserHistory] = useState<BrowserHistoryEntry[]>([]);
  const [notifications, setNotifications] = useState<NotificationEntry[]>([]);
  const [payments, setPayments] = useState<PaymentTransaction[]>([]);
  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [searchResults, setSearchResults] = useState<SearchResultItem[]>([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [acquisitionStatus, setAcquisitionStatus] = useState<string | null>(null);

  // Load initial data
  useEffect(() => {
    loadCases();
    loadAllData();
  }, []);

  const loadCases = async () => {
    try {
      const data = await fetchAPI<{ cases: ForensicCase[] }>('/api/cases');
      setCases(data.cases || []);
      if (data.cases?.length > 0 && !selectedCase) {
        setSelectedCase(data.cases[0]);
      }
    } catch (error) {
      console.error('Failed to load cases:', error);
    }
  };

  const loadAllData = useCallback(async () => {
    setLoading(true);
    try {
      const [msgRes, callRes, conRes, photoRes, locRes, appRes, browserRes, notifRes, payRes, timelineRes] = await Promise.all([
        fetchAPI<{ messages: MessageData[] }>('/api/data/messages'),
        fetchAPI<{ calls: CallLogEntry[] }>('/api/data/calls'),
        fetchAPI<{ contacts: ContactInfo[] }>('/api/data/contacts'),
        fetchAPI<{ photos: PhotoMetadata[] }>('/api/data/photos'),
        fetchAPI<{ locations: LocationInfo[] }>('/api/data/location'),
        fetchAPI<{ apps: AppData[] }>('/api/data/apps'),
        fetchAPI<{ history: BrowserHistoryEntry[] }>('/api/data/browser'),
        fetchAPI<{ notifications: NotificationEntry[] }>('/api/data/notifications'),
        fetchAPI<{ transactions: PaymentTransaction[] }>('/api/data/payments'),
        fetchAPI<{ timeline: TimelineEvent[] }>('/api/analyze/timeline')
      ]);
      
      setMessages(msgRes.messages || []);
      setCalls(callRes.calls || []);
      setContacts(conRes.contacts || []);
      setPhotos(photoRes.photos || []);
      setLocations(locRes.locations || []);
      setApps(appRes.apps || []);
      setBrowserHistory(browserRes.history || []);
      setNotifications(notifRes.notifications || []);
      setPayments(payRes.transactions || []);
      setTimeline(timelineRes.timeline || []);
    } catch (error) {
      console.error('Failed to load data:', error);
    } finally {
      setLoading(false);
    }
  }, []);

  const handleAcquireDevice = async (deviceType: 'ios' | 'android') => {
    setAcquisitionStatus('acquiring...');
    try {
      const endpoint = deviceType === 'ios' ? '/api/acquire/ios' : '/api/acquire/android';
      const result = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          acquisitionType: 'logical',
          includeDeleted: true,
          enableDeepScan: false
        })
      });
      const json = await result.json();
      if (json.success) {
        setAcquisitionStatus('success');
        setTimeout(() => {
          setAcquisitionStatus(null);
          loadAllData();
        }, 2000);
      }
    } catch (error) {
      setAcquisitionStatus('error');
      setTimeout(() => setAcquisitionStatus(null), 3000);
    }
  };

  const handleKeywordSearch = async () => {
    if (!searchQuery.trim()) return;
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/analyze/keywords`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: searchQuery, includeContext: true })
      });
      const json = await res.json();
      setSearchResults(json.data?.results || []);
    } catch (error) {
      console.error('Search failed:', error);
    } finally {
      setLoading(false);
    }
  };

  const handleHashVerify = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/hash/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ algorithm: 'sha256' })
      });
      const json = await res.json();
      alert(json.data?.verification?.match ? 
        '✅ Hash verification passed - Data integrity confirmed!' : 
        '⚠️ Hash mismatch detected - Potential tampering!');
    } catch (error) {
      alert('Verification failed');
    }
  };

  // Data Categories for Grid
  const dataCategories = [
    { name: 'Messages', icon: MessageSquare, count: messages.length, color: 'text-blue-500', desc: 'SMS, iMessage, WhatsApp, Telegram' },
    { name: 'Call Logs', icon: Phone, count: calls.length, color: 'text-green-500', desc: 'Incoming, outgoing, missed calls' },
    { name: 'Contacts', icon: Users, count: contacts.length, color: 'text-purple-500', desc: 'Phone numbers, emails, orgs' },
    { name: 'Photos', icon: Camera, count: photos.length, color: 'text-pink-500', desc: 'Camera roll with EXIF metadata' },
    { name: 'Location', icon: MapPin, count: locations.length, color: 'text-red-500', desc: 'GPS history & geofencing' },
    { name: 'Apps', icon: AppWindow, count: apps.length, color: 'text-orange-500', desc: 'Installed apps & permissions' },
    { name: 'Browser', icon: Globe, count: browserHistory.length, color: 'text-cyan-500', desc: 'History, bookmarks, cache' },
    { name: 'Notifications', icon: Bell, count: notifications.length, color: 'text-yellow-500', desc: 'Push notification log' },
    { name: 'Payments', icon: CreditCard, count: payments.length, color: 'text-emerald-500', desc: 'Transactions & wallet data' },
    { name: 'Health', icon: Heart, count: 1, color: 'text-rose-500', desc: 'Steps, heart rate, sleep' },
    { name: 'Social', icon: Network, count: 2, color: 'text-violet-500', desc: 'Social media activity' },
    { name: 'Artifacts', icon: Database, count: 15, color: 'text-slate-500', desc: 'Forensic artifact catalog' }
  ];

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      {/* Header */}
      <div className="mb-6">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-2 bg-primary/10 rounded-lg">
            <Smartphone className="h-6 w-6 text-primary" />
          </div>
          <div>
            <h1 className="text-2xl font-bold">Mobile Forensics Kit</h1>
            <p className="text-muted-foreground text-sm">iOS & Android Device Acquisition and Analysis</p>
          </div>
        </div>
        
        {/* Status indicators */}
        <div className="flex flex-wrap gap-2 mt-3">
          <Badge variant="outline" className="gap-1">
            <CheckCircle2 className="h-3 w-3 text-green-500" /> Service Online
          </Badge>
          <Badge variant="outline" className="gap-1">
            <Database className="h-3 w-3" /> Port 3182
          </Badge>
          <Badge variant="outline" className="gap-1">
            <Shield className="h-3 w-3 text-blue-500" /> Chain of Custody Active
          </Badge>
        </div>
      </div>

      {/* Acquisition Status */}
      {acquisitionStatus && (
        <Card className="mb-4 border-l-4 border-l-primary">
          <CardContent className="py-3 flex items-center gap-3">
            {acquisitionStatus === 'acquiring' && (
              <>
                <RefreshCw className="h-5 w-5 animate-spin text-primary" />
                <span>Acquiring device... Please wait</span>
                <Progress value={66} className="flex-1 max-w-xs" />
              </>
            )}
            {acquisitionStatus === 'success' && (
              <>
                <CheckCircle2 className="h-5 w-5 text-green-500" />
                <span className="text-green-600">Device acquired successfully!</span>
              </>
            )}
            {acquisitionStatus === 'error' && (
              <>
                <XCircle className="h-5 w-5 text-red-500" />
                <span className="text-red-600">Acquisition failed. Please retry.</span>
              </>
            )}
          </CardContent>
        </Card>
      )}

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <ScrollArea className="w-full">
          <TabsList className="w-full justify-start h-auto flex-wrap gap-1 bg-muted/50 p-2">
            <TabsTrigger value="overview" className="gap-1"><Activity className="h-4 w-4" /> Overview</TabsTrigger>
            <TabsTrigger value="acquire" className="gap-1"><Smartphone className="h-4 w-4" /> Acquire</TabsTrigger>
            <TabsTrigger value="cases" className="gap-1"><FolderOpen className="h-4 w-4" /> Cases</TabsTrigger>
            <TabsTrigger value="messages" className="gap-1"><MessageSquare className="h-4 w-4" /> Messages</TabsTrigger>
            <TabsTrigger value="calls" className="gap-1"><Phone className="h-4 w-4" /> Calls</TabsTrigger>
            <TabsTrigger value="contacts" className="gap-1"><Users className="h-4 w-4" /> Contacts</TabsTrigger>
            <TabsTrigger value="photos" className="gap-1"><ImageIcon className="h-4 w-4" /> Photos</TabsTrigger>
            <TabsTrigger value="location" className="gap-1"><MapPin className="h-4 w-4" /> Location</TabsTrigger>
            <TabsTrigger value="apps" className="gap-1"><AppWindow className="h-4 w-4" /> Apps</TabsTrigger>
            <TabsTrigger value="browser" className="gap-1"><Globe className="h-4 w-4" /> Browser</TabsTrigger>
            <TabsTrigger value="search" className="gap-1"><Search className="h-4 w-4" /> Search</TabsTrigger>
            <TabsTrigger value="timeline" className="gap-1"><Clock className="h-4 w-4" /> Timeline</TabsTrigger>
            <TabsTrigger value="reports" className="gap-1"><FileText className="h-4 w-4" /> Reports</TabsTrigger>
          </TabsList>
        </ScrollArea>

        {/* OVERVIEW TAB */}
        <TabsContent value="overview" className="space-y-4">
          {/* Data Categories Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-3">
            {dataCategories.map((cat) => (
              <Card key={cat.name} className="cursor-pointer hover:border-primary/50 transition-colors" onClick={() => setActiveTab(cat.name.toLowerCase())}>
                <CardContent className="p-4 text-center">
                  <cat.icon className={`h-8 w-8 mx-auto mb-2 ${cat.color}`} />
                  <div className="font-medium text-sm">{cat.name}</div>
                  <div className="text-2xl font-bold">{cat.count}</div>
                  <div className="text-xs text-muted-foreground truncate">{cat.desc}</div>
                </CardContent>
              </Card>
            ))}
          </div>

          {/* Quick Stats Row */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <MessageSquare className="h-8 w-8 text-blue-500" />
                <div>
                  <div className="text-2xl font-bold">{messages.length}</div>
                  <div className="text-xs text-muted-foreground">Total Messages</div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <Phone className="h-8 w-8 text-green-500" />
                <div>
                  <div className="text-2xl font-bold">{calls.length}</div>
                  <div className="text-xs text-muted-foreground">Call Records</div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <MapPin className="h-8 w-8 text-red-500" />
                <div>
                  <div className="text-2xl font-bold">{locations.length}</div>
                  <div className="text-xs text-muted-foreground">Location Points</div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 flex items-center gap-3">
                <Database className="h-8 w-8 text-purple-500" />
                <div>
                  <div className="text-2xl font-bold">{apps.length}</div>
                  <div className="text-xs text-muted-foreground">Apps Analyzed</div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Recent Activity Timeline Preview */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2"><Clock className="h-5 w-5" /> Recent Activity</CardTitle>
            </CardHeader>
            <CardContent>
              <ScrollArea className="max-h-64">
                <div className="space-y-3">
                  {timeline.slice(0, 10).map((event) => (
                    <div key={event.id} className="flex items-start gap-3 p-2 rounded-lg hover:bg-muted/50">
                      <div className={`w-2 h-2 rounded-full mt-2 ${
                        event.significance === 'critical' ? 'bg-red-500' :
                        event.significance === 'high' ? 'bg-orange-500' :
                        event.significance === 'medium' ? 'bg-yellow-500' : 'bg-gray-400'
                      }`} />
                      <div className="flex-1 min-w-0">
                        <div className="text-sm font-medium truncate">{event.summary}</div>
                        <div className="text-xs text-muted-foreground">{formatTimestamp(event.timestamp)}</div>
                      </div>
                      <Badge variant="outline" className="text-xs capitalize">{event.type}</Badge>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ACQUIRE TAB */}
        <TabsContent value="acquire" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* iOS Acquisition */}
            <Card className="border-2 border-dashed border-blue-300 hover:border-blue-500 transition-colors">
              <CardHeader className="text-center pb-2">
                <div className="mx-auto mb-2 p-3 bg-blue-100 dark:bg-blue-900/30 rounded-full w-fit">
                  <Smartphone className="h-10 w-10 text-blue-600" />
                </div>
                <CardTitle>iOS Device</CardTitle>
                <CardDescription>iPhone, iPad acquisition via iTunes backup or physical extraction</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-2 text-sm">
                  <div className="p-2 bg-muted rounded"><Lock className="h-4 w-4 inline mr-1" /> Logical</div>
                  <div className="p-2 bg-muted rounded"><Database className="h-4 w-4 inline mr-1" /> Backup</div>
                  <div className="p-2 bg-muted rounded"><Fingerprint className="h-4 w-4 inline mr-1" /> Keychain</div>
                  <div className="p-2 bg-muted rounded"><Shield className="h-4 w-4 inline mr-1" /> Encrypted</div>
                </div>
                <Button className="w-full" onClick={() => handleAcquireDevice('ios')}>
                  <Download className="h-4 w-4 mr-2" /> Start iOS Acquisition
                </Button>
              </CardContent>
            </Card>

            {/* Android Acquisition */}
            <Card className="border-2 border-dashed border-green-300 hover:border-green-500 transition-colors">
              <CardHeader className="text-center pb-2">
                <div className="mx-auto mb-2 p-3 bg-green-100 dark:bg-green-900/30 rounded-full w-fit">
                  <Smartphone className="h-10 w-10 text-green-600" />
                </div>
                <CardTitle>Android Device</CardTitle>
                <CardDescription>ADB backup, full filesystem, or chip-off extraction</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-2 text-sm">
                  <div className="p-2 bg-muted rounded"><TerminalIcon className="h-4 w-4 inline mr-1" /> ADB</div>
                  <div className="p-2 bg-muted rounded"><HardDrive className="h-4 w-4 inline mr-1" /> Full FS</div>
                  <div className="p-2 bg-muted rounded"><Unlock className="h-4 w-4 inline mr-1" /> Root</div>
                  <div className="p-2 bg-muted rounded"><Zap className="h-4 w-4 inline mr-1" /> Chip-off</div>
                </div>
                <Button className="w-full" variant="secondary" onClick={() => handleAcquireDevice('android')}>
                  <Download className="h-4 w-4 mr-2" /> Start Android Acquisition
                </Button>
              </CardContent>
            </Card>
          </div>

          {/* Backup Import */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2"><Upload className="h-5 w-5" /> Import Backup File</CardTitle>
              <CardDescription>Import existing iTunes (.itun) or ADB (.ab) backup files</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex gap-3">
                <Input placeholder="/path/to/backup.itun or /path/to/backup.ab" className="flex-1" />
                <Button variant="outline">
                  <FolderOpen className="h-4 w-4 mr-2" /> Browse
                </Button>
                <Button>Import</Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* CASES TAB */}
        <TabsContent value="cases" className="space-y-4">
          <div className="flex justify-between items-center">
            <h3 className="text-lg font-semibold">Forensic Cases</h3>
            <Dialog>
              <DialogTrigger asChild>
                <Button><PlusIcon className="h-4 w-4 mr-2" /> New Case</Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>Create New Case</DialogTitle>
                  <DialogDescription>Initialize a new forensic investigation case</DialogDescription>
                </DialogHeader>
                <div className="space-y-4 py-4">
                  <Input placeholder="Case Title" />
                  <textarea placeholder="Description..." className="w-full min-h-[100px] rounded-md border p-3 text-sm" />
                  <div className="grid grid-cols-2 gap-3">
                    <select className="rounded-md border p-2 text-sm">
                      <option>Medium Priority</option>
                      <option>Low Priority</option>
                      <option>High Priority</option>
                      <option>Critical</option>
                    </select>
                    <Input placeholder="Examiner Name" />
                  </div>
                  <Button className="w-full">Create Case</Button>
                </div>
              </DialogContent>
            </Dialog>
          </div>

          <div className="grid gap-4">
            {cases.map((case_) => (
              <Card key={case_.id} className={`cursor-pointer transition-colors ${selectedCase?.id === case_.id ? 'border-primary' : ''}`} onClick={() => setSelectedCase(case_)}>
                <CardContent className="p-4">
                  <div className="flex items-start justify-between">
                    <div className="flex items-start gap-3">
                      <div className={`w-3 h-3 rounded-full mt-1.5 ${getStatusColor(case_.status)}`} />
                      <div>
                        <div className="font-semibold">{case_.title}</div>
                        <div className="text-sm text-muted-foreground">{case_.caseNumber} • {case_.examiner}</div>
                        <div className="text-xs text-muted-foreground mt-1 line-clamp-1">{case_.description}</div>
                        <div className="flex gap-1 mt-2">
                          {case_.tags.map(tag => (
                            <Badge key={tag} variant="secondary" className="text-xs">{tag}</Badge>
                          ))}
                        </div>
                      </div>
                    </div>
                    <div className="text-right">
                      <Badge variant={getPriorityColor(case_.priority)}>{case_.priority.toUpperCase()}</Badge>
                      <div className="text-xs text-muted-foreground mt-1">{formatTimestamp(case_.updatedAt)}</div>
                      <div className="text-xs mt-1">{case_.evidenceCount.toLocaleString()} artifacts</div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* MESSAGES TAB */}
        <TabsContent value="messages" className="space-y-4">
          <div className="flex gap-3 items-center">
            <Input placeholder="Filter by contact or content..." className="flex-1" />
            <select className="rounded-md border p-2 text-sm">
              <option>All Types</option>
              <option>SMS</option>
              <option>iMessage</option>
              <option>WhatsApp</option>
              <option>Telegram</option>
              <option>Signal</option>
            </select>
            <Button variant="outline" size="icon"><Filter className="h-4 w-4" /></Button>
          </div>

          {/* Message Statistics */}
          <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
            <Card><CardContent className="p-3 text-center"><div className="text-lg font-bold">{messages.length}</div><div className="text-xs text-muted-foreground">Total</div></CardContent></Card>
            <Card><CardContent className="p-3 text-center"><div className="text-lg font-bold text-blue-500">{messages.filter(m => m.type === 'imessage').length}</div><div className="text-xs text-muted-foreground">iMessage</div></CardContent></Card>
            <Card><CardContent className="p-3 text-center"><div className="text-lg font-bold text-green-500">{messages.filter(m => m.type === 'whatsapp').length}</div><div className="text-xs text-muted-foreground">WhatsApp</div></CardContent></Card>
            <Card><CardContent className="p-3 text-center"><div className="text-lg font-bold text-sky-500">{messages.filter(m => m.type === 'telegram').length}</div><div className="text-xs text-muted-foreground">Telegram</div></CardContent></Card>
            <Card><CardContent className="p-3 text-center"><div className="text-lg font-bold text-red-500">{messages.filter(m => m.isDeleted).length}</div><div className="text-xs text-muted-foreground">Deleted</div></CardContent></Card>
          </div>

          {/* Message Chat View */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">Conversation View</CardTitle>
            </CardHeader>
            <CardContent>
              <ScrollArea className="max-h-[500px]">
                <div className="space-y-3">
                  {messages.map((msg) => (
                    <div key={msg.id} className={`flex ${msg.direction === 'outgoing' ? 'justify-end' : 'justify-start'}`}>
                      <div className={`max-w-[80%] rounded-2xl px-4 py-2 ${
                        msg.direction === 'outgoing' 
                          ? 'bg-primary text-primary-foreground rounded-br-md' 
                          : 'bg-muted rounded-bl-md'
                      }`}>
                        <div className="flex items-center gap-2 mb-1">
                          <span className="text-xs font-medium opacity-70">{msg.contactName}</span>
                          <span className={`w-2 h-2 rounded-full ${getMessageTypeColor(msg.type)}`} />
                          {msg.isDeleted && <EyeOff className="h-3 w-3 opacity-50" />}
                        </div>
                        <div className="text-sm">{msg.content}</div>
                        {msg.attachments.length > 0 && (
                          <div className="mt-2 space-y-1">
                            {msg.attachments.map((att, i) => (
                              <div key={i} className="flex items-center gap-2 text-xs opacity-80 bg-black/10 rounded px-2 py-1">
                                <PaperclipIcon className="h-3 w-3" /> {att.name} ({formatBytes(att.size)})
                              </div>
                            ))}
                          </div>
                        )}
                        <div className={`text-xs mt-1 ${msg.direction === 'outgoing' ? 'text-right' : ''} opacity-60`}>
                          {formatTimestamp(msg.timestamp)}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* CALLS TAB */}
        <TabsContent value="calls" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-4">
            <Card><CardContent className="p-3 text-center"><Phone className="h-5 w-5 mx-auto text-green-500 mb-1" /><div className="text-lg font-bold">{calls.filter(c => c.type === 'incoming').length}</div><div className="text-xs text-muted-foreground">Incoming</div></CardContent></Card>
            <Card><CardContent className="p-3 text-center"><Phone className="h-5 w-5 mx-auto text-blue-500 mb-1" /><div className="text-lg font-bold">{calls.filter(c => c.type === 'outgoing').length}</div><div className="text-xs text-muted-foreground">Outgoing</div></CardContent></Card>
            <Card><CardContent className="p-3 text-center"><Phone className="h-5 w-5 mx-auto text-red-500 mb-1" /><div className="text-lg font-bold">{calls.filter(c => c.type === 'missed').length}</div><div className="text-xs text-muted-foreground">Missed</div></CardContent></Card>
            <Card><CardContent className="p-3 text-center"><Clock className="h-5 w-5 mx-auto text-purple-500 mb-1" /><div className="text-lg font-bold">{formatDuration(calls.reduce((sum, c) => sum + c.duration, 0))}</div><div className="text-xs text-muted-foreground">Total Time</div></CardContent></Card>
          </div>

          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Type</TableHead>
                    <TableHead>Contact</TableHead>
                    <TableHead>Number</TableHead>
                    <TableHead>Duration</TableHead>
                    <TableHead>Date/Time</TableHead>
                    <TableHead>Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {calls.map((call) => (
                    <TableRow key={call.id}>
                      <TableCell>{getCallTypeIcon(call.type)}</TableCell>
                      <TableCell className="font-medium">{call.contactName}</TableCell>
                      <TableCell className="font-mono text-sm">{call.phoneNumber}</TableCell>
                      <TableCell>{call.duration > 0 ? formatDuration(call.duration) : '-'}</TableCell>
                      <TableCell className="text-sm text-muted-foreground">{formatTimestamp(call.timestamp)}</TableCell>
                      <TableCell>
                        {call.isDeleted ? <Badge variant="outline" className="text-red-500">Deleted</Badge> : <Badge variant="outline">Normal</Badge>}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* CONTACTS TAB */}
        <TabsContent value="contacts" className="space-y-4">
          <div className="flex gap-3">
            <Input placeholder="Search contacts..." className="flex-1" />
            <Button variant="outline"><Filter className="h-4 w-4 mr-2" /> Filter</Button>
          </div>

          <div className="grid gap-3">
            {contacts.map((contact) => (
              <Card key={contact.id}>
                <CardContent className="p-4">
                  <div className="flex items-start gap-4">
                    <div className="w-12 h-12 rounded-full bg-gradient-to-br from-primary/20 to-primary/5 flex items-center justify-center">
                      <Users className="h-6 w-6 text-primary" />
                    </div>
                    <div className="flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold">{contact.firstName} {contact.lastName}</span>
                        {contact.organization && <Badge variant="outline">{contact.organization}</Badge>}
                      </div>
                      <div className="text-sm text-muted-foreground mt-1">
                        {contact.phones.map(p => (
                          <span key={p.number} className="mr-3">{p.number}</span>
                        ))}
                      </div>
                      <div className="text-sm text-muted-foreground">
                        {contact.emails.map(e => (
                          <span key={e.address} className="mr-3">{e.address}</span>
                        ))}
                      </div>
                      {contact.notes && (
                        <div className="text-xs text-muted-foreground mt-2 italic">{contact.notes}</div>
                      )}
                      <div className="flex items-center gap-3 mt-2">
                        <div className="text-xs text-muted-foreground">Last contacted: {formatTimestamp(contact.lastContacted)}</div>
                        <div className="flex items-center gap-1">
                          <span className="text-xs text-muted-foreground">Strength:</span>
                          <Progress value={contact.relationshipStrength} className="w-20 h-1.5" />
                          <span className="text-xs">{contact.relationshipStrength}%</span>
                        </div>
                      </div>
                      {contact.socialProfiles.length > 0 && (
                        <div className="flex gap-1 mt-2">
                          {contact.socialProfiles.map(sp => (
                            <Badge key={sp.platform} variant="secondary" className="text-xs">{sp.platform}: @{sp.username}</Badge>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* PHOTOS TAB */}
        <TabsContent value="photos" className="space-y-4">
          <div className="flex gap-2 mb-4">
            <Badge variant="outline" className="cursor-pointer">All ({photos.length})</Badge>
            <Badge variant="outline" className="cursor-pointer">With GPS ({photos.filter(p => p.exif.latitude !== 0).length})</Badge>
            <Badge variant="outline" className="cursor-pointer">Deleted ({photos.filter(p => p.isDeleted).length})</Badge>
            <Badge variant="outline" className="cursor-pointer">Screenshots ({photos.filter(p => p.filename.startsWith('Screenshot')).length})</Badge>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-4">
            {photos.map((photo) => (
              <Card key={photo.id} className="overflow-hidden group cursor-pointer">
                <div className="aspect-square bg-muted relative">
                  <div className="absolute inset-0 flex items-center justify-center">
                    <ImageIcon className="h-16 w-16 text-muted-foreground/30" />
                  </div>
                  {photo.isDeleted && (
                    <div className="absolute top-2 left-2"><Badge variant="destructive" className="text-xs">DELETED</Badge></div>
                  )}
                  {photo.exif.latitude !== 0 && (
                    <div className="absolute top-2 right-2"><MapPin className="h-4 w-4 text-red-500" /></div>
                  )}
                  <div className="absolute bottom-0 left-0 right-0 bg-gradient-to-t from-black/70 to-transparent p-2 opacity-0 group-hover:opacity-100 transition-opacity">
                    <div className="text-white text-xs truncate">{photo.filename}</div>
                    <div className="text-white/70 text-xs">{formatBytes(photo.size)}</div>
                  </div>
                </div>
                <CardContent className="p-3">
                  <div className="text-sm font-medium truncate">{photo.filename}</div>
                  <div className="text-xs text-muted-foreground">{formatTimestamp(photo.takenAt)}</div>
                  <div className="flex items-center gap-2 mt-1 text-xs text-muted-foreground">
                    <span>{photo.exif.cameraMake} {photo.exif.cameraModel}</span>
                    {photo.exif.flash && <Zap className="h-3 w-3" />}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>

          {/* EXIF Detail Panel */}
          <Sheet>
            <SheetTrigger asChild>
              <Button variant="outline" className="w-full"><Eye className="h-4 w-4 mr-2" /> View EXIF Details</Button>
            </SheetTrigger>
            <SheetContent className="w-[400px] sm:w-[540px] overflow-y-auto">
              <SheetHeader>
                <SheetTitle>Photo Metadata (EXIF)</SheetTitle>
                <SheetDescription>Detailed technical information about selected photo</SheetDescription>
              </SheetHeader>
              <div className="mt-6 space-y-4">
                {photos.slice(0, 1).map(photo => (
                  <div key={photo.id} className="space-y-3">
                    <div className="grid grid-cols-2 gap-2 text-sm">
                      <div className="font-medium">Filename:</div><div className="text-right font-mono text-xs break-all">{photo.filename}</div>
                      <div className="font-medium">Path:</div><div className="text-right font-mono text-xs">{photo.path}</div>
                      <div className="font-medium">Size:</div><div className="text-right">{formatBytes(photo.size)}</div>
                      <div className="font-medium">Taken:</div><div className="text-right">{formatTimestamp(photo.takenAt)}</div>
                    </div>
                    <Separator />
                    <div className="font-medium">Camera Info</div>
                    <div className="grid grid-cols-2 gap-2 text-sm">
                      <div>Make:</div><div>{photo.exif.cameraMake || 'N/A'}</div>
                      <div>Model:</div><div>{photo.exif.cameraModel || 'N/A'}</div>
                      <div>Software:</div><div>{photo.exif.software}</div>
                      <div>ISO:</div><div>{photo.exif.iso || 'N/A'}</div>
                      <div>Aperture:</div><div>{photo.exif.aperture || 'N/A'}</div>
                      <div>Shutter:</div><div>{photo.exif.shutterSpeed || 'N/A'}</div>
                      <div>Focal Length:</div><div>{photo.exif.focalLength || 'N/A'}mm</div>
                      <div>Flash:</div><div>{photo.exif.flash ? 'Yes' : 'No'}</div>
                    </div>
                    <Separator />
                    <div className="font-medium">GPS Data</div>
                    <div className="grid grid-cols-2 gap-2 text-sm">
                      <div>Latitude:</div><div className="font-mono">{photo.exif.latitude || 'N/A'}</div>
                      <div>Longitude:</div><div className="font-mono">{photo.exif.longitude || 'N/A'}</div>
                      <div>Altitude:</div><div>{photo.exif.altitude || 'N/A'}m</div>
                      <div>GPS Time:</div><div>{photo.exif.gpsDateTime || 'N/A'}</div>
                    </div>
                    {photo.exif.latitude !== 0 && (
                      <div className="p-3 bg-red-50 dark:bg-red-950/20 rounded-lg text-sm">
                        <MapPin className="h-4 w-4 inline text-red-500 mr-1" />
                        GPS location embedded in this image
                      </div>
                    )}
                    <Separator />
                    <div className="font-medium">Integrity Hashes</div>
                    <div className="space-y-1 text-xs font-mono">
                      <div className="flex items-center gap-2"><span className="w-12">MD5:</span><code className="break-all">{photo.hash.md5.substring(0, 32)}...</code><Copy className="h-3 w-3 cursor-pointer" /></div>
                      <div className="flex items-center gap-2"><span className="w-12">SHA1:</span><code className="break-all">{photo.hash.sha1.substring(0, 32)}...</code><Copy className="h-3 w-3 cursor-pointer" /></div>
                      <div className="flex items-center gap-2"><span className="w-12">SHA256:</span><code className="break-all">{photo.hash.sha256.substring(0, 32)}...</code><Copy className="h-3 w-3 cursor-pointer" /></div>
                    </div>
                  </div>
                ))}
              </div>
            </SheetContent>
          </Sheet>
        </TabsContent>

        {/* LOCATION TAB */}
        <TabsContent value="location" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-4">
            <Card><CardContent className="p-4"><MapPin className="h-8 w-8 text-red-500 mb-2" /><div className="text-2xl font-bold">{locations.length}</div><div className="text-sm text-muted-foreground">Location Points</div></CardContent></Card>
            <Card><CardContent className="p-4"><Globe className="h-8 w-8 text-blue-500 mb-2" /><div className="text-2xl font-bold">{[...new Set(locations.map(l => l.address.split(',')[1]?.trim()))].filter(Boolean).length}</div><div className="text-sm text-muted-foreground">Unique Areas</div></CardContent></Card>
            <Card><CardContent className="p-4"><Calendar className="h-8 w-8 text-green-500 mb-2" /><div className="text-2xl font-bold">{locations.length > 0 ? Math.ceil((new Date(locations[0].timestamp).getTime() - new Date(locations[locations.length - 1].timestamp).getTime()) / 86400000) : 0}</div><div className="text-sm text-muted-foreground">Days Covered</div></CardContent></Card>
          </div>

          {/* Location Timeline Visualization */}
          <Card>
            <CardHeader>
              <CardTitle className="text-base flex items-center gap-2"><MapPin className="h-5 w-5" /> Location Timeline</CardTitle>
            </CardHeader>
            <CardContent>
              <ScrollArea className="max-h-[400px]">
                <div className="relative">
                  <div className="absolute left-4 top-0 bottom-0 w-0.5 bg-border" />
                  <div className="space-y-4">
                    {locations.map((loc, idx) => (
                      <div key={idx} className="relative pl-10">
                        <div className="absolute left-2.5 w-3 h-3 rounded-full bg-primary border-2 border-background" />
                        <Card className="ml-2">
                          <CardContent className="p-3">
                            <div className="flex items-start justify-between">
                              <div>
                                <div className="font-medium text-sm">{loc.address}</div>
                                <div className="text-xs text-muted-foreground mt-1">
                                  <MapPin className="h-3 w-3 inline mr-1" />
                                  {loc.latitude.toFixed(4)}, {loc.longitude.toFixed(4)} • ±{loc.accuracy}m
                                </div>
                              </div>
                              <div className="text-xs text-muted-foreground whitespace-nowrap ml-2">
                                {formatTimestamp(loc.timestamp)}
                              </div>
                            </div>
                          </CardContent>
                        </Card>
                      </div>
                    ))}
                  </div>
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* APPS TAB */}
        <TabsContent value="apps" className="space-y-4">
          <div className="flex gap-2 mb-4">
            <Badge variant="outline" cursor-pointer>All Apps</Badge>
            <Badge variant="outline" cursor-pointer>Sensitive Data ({apps.filter(a => a.hasSensitiveData).length})</Badge>
            <Badge variant="outline" cursor-pointer>Data Extracted ({apps.filter(a => a.dataExtracted).length})</Badge>
          </div>

          <div className="grid gap-3">
            {apps.map((app) => (
              <Card key={app.id} className={app.hasSensitiveData ? 'border-orange-300' : ''}>
                <CardContent className="p-4">
                  <div className="flex items-start justify-between">
                    <div className="flex items-start gap-3">
                      <div className="w-10 h-10 rounded-lg bg-muted flex items-center justify-center">
                        <AppWindow className="h-5 w-5 text-muted-foreground" />
                      </div>
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-semibold">{app.appName}</span>
                          {app.hasSensitiveData && <AlertTriangle className="h-4 w-4 text-orange-500" />}
                          {!app.dataExtracted && <Lock className="h-4 w-4 text-red-500" />}
                        </div>
                        <div className="text-xs text-muted-foreground font-mono">{app.packageName} v{app.version}</div>
                        <div className="flex gap-1 mt-2 flex-wrap">
                          {app.permissions.slice(0, 5).map(perm => (
                            <Badge key={perm} variant="secondary" className="text-xs">{perm}</Badge>
                          ))}
                          {app.permissions.length > 5 && <Badge variant="secondary" className="text-xs">+{app.permissions.length - 5}</Badge>}
                        </div>
                      </div>
                    </div>
                    <div className="text-right text-sm">
                      <div>{formatBytes(app.dataSize)}</div>
                      <div className="text-xs text-muted-foreground">{Math.round(app.usageTime / 60)}h used</div>
                      <div className="text-xs text-muted-foreground">Last: {formatTimestamp(app.lastUsed).split(',')[0]}</div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* BROWSER TAB */}
        <TabsContent value="browser" className="space-y-4">
          <div className="flex gap-3">
            <Input placeholder="Search browsing history..." className="flex-1" />
            <Button variant="outline"><Filter className="h-4 w-4 mr-2" /> Filters</Button>
          </div>

          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Title</TableHead>
                    <TableHead>URL</TableHead>
                    <TableHead className="text-center">Visits</TableHead>
                    <TableHead>Last Visit</TableHead>
                    <TableHead>Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {browserHistory.map((entry) => (
                    <TableRow key={entry.id}>
                      <TableCell className="font-medium max-w-[200px] truncate">{entry.title}</TableCell>
                      <TableCell className="font-mono text-xs max-w-[250px] truncate">
                        <a href={entry.url} target="_blank" rel="noopener noreferrer" className="hover:text-primary flex items-center gap-1">
                          {entry.url.replace('https://', '')}
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      </TableCell>
                      <TableCell className="text-center">
                        <Badge variant="outline">{entry.visitCount}</Badge>
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">{formatTimestamp(entry.lastVisit).split(',')[0]}</TableCell>
                      <TableCell>
                        {entry.isBookmarked ? <Badge variant="default" className="text-xs">★ Bookmarked</Badge> : '-'}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* SEARCH TAB */}
        <TabsContent value="search" className="space-y-4">
          <Card>
            <CardContent className="p-4">
              <div className="flex gap-3">
                <Input 
                  placeholder="Search across all acquired data (messages, calls, contacts, browser, apps)..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleKeywordSearch()}
                  className="flex-1"
                />
                <Button onClick={handleKeywordSearch} disabled={loading || !searchQuery.trim()}>
                  <Search className="h-4 w-4 mr-2" /> Search
                </Button>
              </div>
            </CardContent>
          </Card>

          {searchResults.length > 0 && (
            <>
              <div className="flex gap-2 text-sm text-muted-foreground">
                <span>{searchResults.length} results found for "{searchQuery}"</span>
              </div>
              <div className="space-y-2">
                {searchResults.map((result) => (
                  <Card key={result.id} className="cursor-pointer hover:bg-muted/50">
                    <CardContent className="p-3">
                      <div className="flex items-start gap-3">
                        <Badge variant="outline" className="capitalize mt-0.5">{result.category}</Badge>
                        <div className="flex-1 min-w-0">
                          <div className="text-sm font-medium">{result.context}</div>
                          <div className="text-xs text-muted-foreground mt-1">{formatTimestamp(result.timestamp)}</div>
                        </div>
                        <div className="flex items-center gap-1">
                          <div className="text-xs text-muted-foreground">Relevance:</div>
                          <Progress value={result.relevanceScore} className="w-16 h-1.5" />
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>
            </>
          )}

          {searchQuery && searchResults.length === 0 && !loading && (
            <Card>
              <CardContent className="p-8 text-center text-muted-foreground">
                <Search className="h-12 w-12 mx-auto mb-3 opacity-30" />
                <div>No results found for "{searchQuery}"</div>
                <div className="text-sm mt-1">Try different keywords or check your spelling</div>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* TIMELINE TAB */}
        <TabsContent value="timeline" className="space-y-4">
          <div className="flex gap-2 flex-wrap">
            <Badge variant="outline" className="cursor-pointer">All Events</Badge>
            <Badge variant="outline" className="cursor-pointer">Messages</Badge>
            <Badge variant="outline" className="cursor-pointer">Calls</Badge>
            <Badge variant="outline" className="cursor-pointer">Locations</Badge>
            <Badge variant="outline" className="cursor-pointer">Critical Only</Badge>
          </div>

          <Card>
            <CardContent className="p-0">
              <ScrollArea className="max-h-[600px]">
                <div className="divide-y">
                  {timeline.map((event) => (
                    <div key={event.id} className="p-4 flex items-start gap-4 hover:bg-muted/30 transition-colors">
                      <div className={`w-10 h-10 rounded-full flex items-center justify-center shrink-0 ${
                        event.type === 'message' ? 'bg-blue-100 text-blue-600' :
                        event.type === 'call' ? 'bg-green-100 text-green-600' :
                        event.type === 'location' ? 'bg-red-100 text-red-600' :
                        event.type === 'payment' ? 'bg-emerald-100 text-emerald-600' :
                        'bg-gray-100 text-gray-600'
                      }`}>
                        {event.type === 'message' && <MessageSquare className="h-5 w-5" />}
                        {event.type === 'call' && <Phone className="h-5 w-5" />}
                        {event.type === 'location' && <MapPin className="h-5 w-5" />}
                        {event.type === 'payment' && <CreditCard className="h-5 w-5" />}
                        {['app_usage', 'browser', 'notification'].includes(event.type) && <Clock className="h-5 w-5" />}
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="font-medium">{event.summary}</div>
                        <div className="text-sm text-muted-foreground mt-0.5">{formatTimestamp(event.timestamp)}</div>
                      </div>
                      <div className="shrink-0">
                        <Badge variant={
                          event.significance === 'critical' ? 'destructive' :
                          event.significance === 'high' ? 'default' :
                          event.significance === 'medium' ? 'secondary' : 'outline'
                        } className="capitalize">
                          {event.significance}
                        </Badge>
                      </div>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* REPORTS TAB */}
        <TabsContent value="reports" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            <Card className="cursor-pointer hover:border-primary/50 transition-colors">
              <CardContent className="p-6 text-center">
                <FileText className="h-12 w-12 mx-auto mb-3 text-red-500" />
                <div className="font-semibold">PDF Report</div>
                <div className="text-sm text-muted-foreground mt-1">Complete forensic report in PDF format</div>
                <Button className="w-full mt-4" variant="outline">
                  <Download className="h-4 w-4 mr-2" /> Generate PDF
                </Button>
              </CardContent>
            </Card>
            <Card className="cursor-pointer hover:border-primary/50 transition-colors">
              <CardContent className="p-6 text-center">
                <BarChart3 className="h-12 w-12 mx-auto mb-3 text-blue-500" />
                <div className="font-semibold">HTML Report</div>
                <div className="text-sm text-muted-foreground mt-1">Interactive HTML report with charts</div>
                <Button className="w-full mt-4" variant="outline">
                  <Download className="h-4 w-4 mr-2" /> Generate HTML
                </Button>
              </CardContent>
            </Card>
            <Card className="cursor-pointer hover:border-primary/50 transition-colors">
              <CardContent className="p-6 text-center">
                <Database className="h-12 w-12 mx-auto mb-3 text-green-500" />
                <div className="font-semibold">JSON Export</div>
                <div className="text-sm text-muted-foreground mt-1">Raw data export in JSON format</div>
                <Button className="w-full mt-4" variant="outline">
                  <Download className="h-4 w-4 mr-2" /> Export JSON
                </Button>
              </CardContent>
            </Card>
          </div>

          {/* Hash Verification Section */}
          <Card className="border-l-4 border-l-purple-500">
            <CardHeader>
              <CardTitle className="flex items-center gap-2"><Hash className="h-5 w-5" /> Chain of Custody Verification</CardTitle>
              <CardDescription>Verify data integrity using cryptographic hashes</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="p-4 bg-muted rounded-lg text-center">
                  <Fingerprint className="h-8 w-8 mx-auto mb-2 text-blue-500" />
                  <div className="font-medium">MD5</div>
                  <div className="text-xs font-mono text-muted-foreground mt-1 break-all">d41d8cd98f00b204e9800998ecf8427e</div>
                </div>
                <div className="p-4 bg-muted rounded-lg text-center">
                  <Fingerprint className="h-8 w-8 mx-auto mb-2 text-green-500" />
                  <div className="font-medium">SHA-1</div>
                  <div className="text-xs font-mono text-muted-foreground mt-1 break-all">da39a3ee5e6b4b0d3255bfef95601890afd80709</div>
                </div>
                <div className="p-4 bg-muted rounded-lg text-center">
                  <Fingerprint className="h-8 w-8 mx-auto mb-2 text-purple-500" />
                  <div className="font-medium">SHA-256</div>
                  <div className="text-xs font-mono text-muted-foreground mt-1 break-all">e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</div>
                </div>
              </div>
              <Button onClick={handleHashVerify} className="w-full">
                <Shield className="h-4 w-4 mr-2" /> Verify Hash Integrity
              </Button>
            </CardContent>
          </Card>

          {/* Report Summary */}
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Current Session Summary</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-center">
                <div><div className="text-2xl font-bold">{messages.length + calls.length + contacts.length}</div><div className="text-xs text-muted-foreground">Records Analyzed</div></div>
                <div><div className="text-2xl font-bold">{photos.length}</div><div className="text-xs text-muted-foreground">Photos Processed</div></div>
                <div><div className="text-2xl font-bold">{locations.length}</div><div className="text-xs text-muted-foreground">GPS Points</div></div>
                <div><div className="text-2xl font-bold">{apps.length}</div><div className="text-xs text-muted-foreground">Apps Examined</div></div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Additional Icons
function PlusIcon(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M5 12h14" /><path d="M12 5v14" />
    </svg>
  );
}

function TerminalIcon(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <polyline points="4 17 10 11 4 5" /><line x1="12" y1="19" x2="20" y2="19" />
    </svg>
  );
}

function HardDrive(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <line x1="22" y1="12" x2="2" y2="12" /><path d="M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z" /><line x1="6" y1="16" x2="6.01" y2="16" /><line x1="10" y1="16" x2="10.01" y2="16" />
    </svg>
  );
}

function PaperclipIcon(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="m21.44 11.05-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48" />
    </svg>
  );
}
