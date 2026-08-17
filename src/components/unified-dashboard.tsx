'use client';

import React, { useState, useEffect, useMemo } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from '@/components/ui/chart';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  Line,
  LineChart,
  XAxis,
  YAxis,
  CartesianGrid,
  PieChart,
  Pie,
  Cell,
  RadarChart,
  Radar,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
} from 'recharts';
import {
  Activity,
  Shield,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Search,
  Target,
  Crosshair,
  Zap,
  Eye,
  Lock,
  Unlock,
  Globe,
  Server,
  Wifi,
  Database,
  FileText,
  BarChart3,
  TrendingUp,
  TrendingDown,
  Clock,
  RefreshCw,
  Filter,
  Star,
  Heart,
  Settings,
  Bell,
  Radio,
  Bug,
  Skull,
  Fingerprint,
  Key,
  Cloud,
  Monitor,
  Smartphone,
  Usb,
  Bluetooth,
  Camera,
  MapPin,
  Plane,
  Car,
  Cpu,
  Terminal,
  Code,
  Network,
  GitBranch,
  Layers,
  Grid3X3,
  LayoutGrid,
  List,
  ChevronDown,
  ChevronRight,
  Play,
  Pause,
  ArrowUpRight,
  ArrowDownRight,
  Minus,
  AlertOctagon,
  Info,
  CheckCircle,
  X,
  ExternalLink,
  Download,
  Calendar,
  Users,
  Building2,
  Globe2,
  ShieldCheck,
  ShieldAlert,
  ShieldOff,
  ScanLine,
  Radar as RadarIcon,
  Binoculars,
  Telescope,
  Satellite,
  Anchor,
  Ship,
  Waves,
  Droplets,
  Thermometer,
  Battery,
  Plug,
  Power,
  Router,
  HardDrive,
  MemoryStick,
  CreditCard,
  Wallet,
  Coins,
  Bitcoin,
  Banknote,
  Receipt,
  FileSearch,
  FileWarning,
  FileQuestion,
  FolderOpen,
  Archive,
  Package,
  Box,
  Container,
  DockerIcon,
  CloudCog,
  CloudUpload,
  CloudDownload,
  Webhook,
  Link2,
  Unlink,
  Chain,
  BrokenLink,
  Hammer,
  Wrench,
  Screwdriver,
  Paintbrush,
  Eraser,
  Type,
  Hash,
  AtSign,
  Hash as Hashtag,
  MessageSquare,
  Send,
  Mail,
  Phone,
  Video,
  Mic,
  Volume2,
  Music,
  Image,
  Film,
  Clapperboard,
  Tv,
  Gamepad2,
  Joystick,
  MousePointer2,
  Keyboard,
  Touchpad,
  Speaker,
  Headphones,
  Watch,
  Glasses,
  Ring,
  Bandage,
  Pill,
  Syringe,
  Stethoscope,
  Bone,
  Dna,
  Microscope,
  TestTube,
  FlaskConical,
  Atom,
  Electron,
  Magnet,
  Gauge,
  Speedometer,
  Timer,
  Stopwatch,
  AlarmClock,
  Hourglass,
  CalendarDays,
  CalendarRange,
  CalendarClock,
  TimerReset,
  History,
  RotateCcw,
  RotateCw,
  Undo2,
  Redo2,
  FlipHorizontal2,
  FlipVertical2,
  Maximize2,
  Minimize2,
  Expand,
  Shrink,
  Fullscreen,
  Minimize,
  Copy,
  Clipboard,
  ClipboardList,
  ClipboardCheck,
  ClipboardX,
  Scissors,
  Paperclip,
  Bookmark,
  Tag,
  Tags,
  Label as LabelIcon,
  Stamp,
  Award,
  Trophy,
  Medal,
  Crown,
  Gem,
  Sparkles,
  Wand2,
  MagicWand,
  PartyPopper,
  Confetti,
  Gift,
  Cake,
  CandlestickChart,
  StockChart,
  LineChart as LineChartIcon,
  PieChart as PieChartIcon,
  Activity as ActivityIcon,
  Pulse,
  Heartbeat,
  Brain,
  Bot,
  Robot,
  Cpu as CpuIcon,
  Chip,
  CircuitBoard,
  Motherboard,
  Ram,
  SdCard,
  SimCard,
  IdCard,
  Passport,
  DriversLicense,
  BadgeCheck,
  BadgeAlert,
  BadgeHelp,
  BadgeInfo,
  UserCheck,
  UserX,
  UserPlus,
  UserMinus,
  UsersRound,
  UserCircle,
  CircleUser,
  User,
  HandMetal,
  Footprints,
  Baby,
  PersonStanding,
  AccessibleIcon,
  Crutch,
  Wheelchair,
  StretchHorizontal,
  StretchVertical,
  Move,
  MoveLeft,
  MoveRight,
  MoveUp,
  MoveDown,
  UpDown,
  LeftRight,
  ArrowsPointingOut,
  ZoomIn,
  ZoomOut,
  Focus,
  Crosshair as CrosshairIcon,
  Target as TargetIcon,
  Bullseye,
  CenterFocus,
  ScanFace,
  ScanLine as ScanLineIcon,
  ScanText,
  ScanBarcode,
  QrCode,
  Barcode,
  Fingerprint as FingerprintIcon,
  ScanEye,
  View,
  EyeOff,
  Invisible,
  Glasses as GlassesIcon,
  Sun,
  Moon,
  Sunrise,
  Sunset,
  CloudRain,
  CloudSnow,
  CloudLightning,
  CloudFog,
  Wind,
  Snowflake,
  Flame,
  Sparkle,
  Zap as ZapIcon,
  Bolt,
  Flashlight,
  Lightbulb,
  Lamp,
  LampDesk,
  CeilingFan,
  Fan,
  AirVent,
  Airplay,
  Cast,
  ProjectionScreen,
  Presentation,
  ScreenShare,
  Share2,
  Share,
  Forward,
  Reply,
  ReplyAll,
  Redirect,
  LogIn,
  LogOut,
  Home,
  Building,
  Store,
  Warehouse,
  Factory,
  OfficeBuilding,
  Landmark,
  School,
  GraduationCap,
  BookOpen,
  BookMarked,
  Library,
  BookCopy,
  FileCode,
  FileJson,
  FileSpreadsheet,
  FileImage,
  FileVideo,
  FileAudio,
  File,
  FilePlus,
  FileMinus,
  FileEdit,
  FileDiff,
  FileSymlink,
  FileInput,
  FileOutput,
  Sheet,
  Table,
  Table2,
  Columns,
  Rows,
  Layout,
  LayoutGrid,
  LayoutList,
  LayoutTemplate,
  PanelLeft,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRight,
  PanelRightClose,
  PanelRightOpen,
  PanelTop,
  PanelBottom,
  PanelBottomClose,
  Sidebar,
  SidebarOpen,
  SidebarClose,
  Menu,
  SlidersHorizontal,
  SlidersVertical,
  Equal,
  NotEqual,
  Divide,
  Plus,
  Minus as MinusIcon,
  Multiply,
  Percent,
  Hash as HashIcon,
  Braces,
  Parentheses,
  Brackets,
  ChevronFirst,
  ChevronLast,
  ChevronsUpDown,
  ChevronsLeft,
  ChevronsRight,
  ChevronsUp,
  ChevronsDown,
  TriangleAlert,
  OctagonAlert,
  Hexagon,
  Square,
  CircleDot,
  CircleSlash,
  CircleDashed,
  CircleEllipsis,
  Loader2,
  Loader,
  Spinner,
  Ellipsis,
  MoreHorizontal,
  MoreVertical,
  GripVertical,
  GripHorizontal,
  Dot,
  Circle,
  Check,
  Pencil,
  PenTool,
  Highlighter,
  Eraser as EraserIcon,
  PaintBucket,
  Fill,
  Stroke,
  BorderAll,
  BorderBottom,
  BorderLeft,
  BorderRight,
  borderTop,
  BorderNone,
  Split,
  Join,
  Merge,
  Unmerge,
  SortAsc,
  SortDesc,
  Filter as FilterIcon,
  Funnel,
  Pipeline,
  Workflow,
  GitFork,
  GitMerge,
  GitPullRequest,
  GitCommit,
  GitBranch as GitBranchIcon,
  Github,
  Gitlab,
  Bitbucket,
  Trello,
  Slack,
  MessageCircle,
  MessageSquarePlus,
  ThumbsUp,
  ThumbsDown,
  Heart as HeartIcon,
  Smile,
  Frown,
  Meh,
  Angry,
  Laugh,
  Grimace,
  Tongue,
  Wink,
  Kiss,
  Drool,
  Sleep,
  Coffee,
  Pizza,
  Hamburger,
  Popcorn,
  Candy,
  IceCreamCone,
  Croissant,
  FrenchFries,
  Apple,
  Cherry,
  Grape,
  Lemon,
  Orange,
  Strawberry,
  Wheat,
  Carrot,
  Egg,
  Milk,
  Cheese,
  Drumstick,
  Bacon,
  Soup,
  Salad,
  CookingPot,
  ChefHat,
  Apron,
  UtensilsCrossed,
  Fork,
  Knife,
  Spoon,
  Chopsticks,
  CupSoda,
  Wine,
  Beer,
  Cocktail,
  Martini,
  ShotGlass,
  Tent,
  Campfire,
  TreePine,
  Flower2,
  Leaf,
  Mountain,
  MountainSnow,
  Volcano,
  Waves as WavesIcon,
  Sailboat,
  Ferry,
  Anchor as AnchorIcon,
  Lighthouse,
  Bus,
  TrainFront,
  Bike,
  Taxi,
  Ambulance,
  Helicopter,
  Rocket,
  Space,
  Orbit,
  Planet,
  Stars,
  Comet,
  Meteor,
  Ufo,
  Alien,
  Ghost,
  Skull as SkullIcon,
  CandyCane,
  PartyBell,
  Music2,
  Music3,
  Music4,
  Disc3,
  Vinyl,
  Radio as RadioIcon,
  Podcast,
  AudioLines,
  AudioWaveform,
  Subtitles,
  Captions,
  ClosedCaptions,
  Subscript,
  Superscript,
  Strikethrough,
  Underline,
  Italic,
  Bold,
  AlignLeft,
  AlignCenter,
  AlignRight,
  AlignJustify,
  Indent,
  Outdent,
  WrapText,
  Truncate,
  Heading1,
  Heading2,
  Heading3,
  Heading4,
  Heading5,
  Heading6,
  Paragraph,
  ListOrdered,
  ListChecks,
  ListTodo,
  ListMinus,
  ListPlus,
  ListTree,
  ListEnd,
  ListStart,
  ListCollapse,
  ListExpand,
  ListFilter,
  ListSearch,
  ListMusic,
  ListVideo,
  ListX,
  ListAudio,
  ListRestart,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  ArrowDown,
  ArrowLeftRight,
  ArrowUpDown,
  ArrowsUpFromLine,
  DoubleArrowLeft,
  DoubleArrowRight,
  DoubleArrowUp,
  DoubleArrowDown,
  CircleChevronLeft,
  CircleChevronRight,
  CircleChevronUp,
  CircleChevronDown,
  SquareArrowLeft,
  SquareArrowRight,
  SquareArrowUp,
  SquareArrowDown,
  ArrowBigLeft,
  ArrowBigRight,
  ArrowBigUp,
  ArrowBigDown,
  ArrowLeftCircle,
  ArrowRightCircle,
  ArrowUpCircle,
  ArrowDownCircle,
  ArrowDownToLine,
  ArrowUpFromLine,
  ArrowLeftToLine,
  ArrowRightToLine,
  ArrowDownToLeft,
  ArrowDownToRight,
  ArrowUpLeft,
  ArrowUpRight,
  ArrowLeftUp,
  ArrowLeftDown,
  ArrowRightUp,
  ArrowRightDown,
  StepBack,
  StepForward,
  SkipBack,
  SkipForward,
  Rewind,
  FastForward,
  Shuffle,
  Repeat,
  Repeat1,
  Loop,
  Pipette,
  Ruler,
  PencilRuler,
  DraftingCompass,
  Compass,
  Map as MapIcon,
  MapPin as MapPinIcon,
  Navigation,
  Locate,
  LocateFixed,
  LocateOff,
  Route,
  SignpostBig,
  Signpost,
  Flag,
  FlagTriangleLeft,
  FlagTriangleRight,
  FlagOff,
  Pennant,
  Pin,
  PinOff,
  Bookmark as BookmarkIcon,
  BookmarkCheck,
  BookmarkMinus,
  BookmarkPlus,
  BookmarkX,
  Ribbon,
  Medal as MedalIcon,
  Award as AwardIcon,
  Trophy as TrophyIcon,
  Gem as GemIcon,
  Crown as CrownIcon,
  Sparkles as SparklesIcon,
  Wand2 as Wand2Icon,
  Sparkle as SparkleIcon,
} from 'lucide-react';

// Types
interface VulnerabilityStats {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

interface ToolStatus {
  id: string;
  name: string;
  category: string;
  status: 'online' | 'offline' | 'running' | 'error';
  icon: React.ComponentType<{ className?: string }>;
  lastRun?: Date;
  findings?: number;
}

interface ActivityItem {
  id: string;
  type: 'scan' | 'finding' | 'alert' | 'action';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  message: string;
  tool: string;
  timestamp: Date;
  details?: string;
}

interface ThreatIntel {
  id: string;
  source: 'osint' | 'darkweb' | 'crypto' | 'cve';
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  iocType: 'ip' | 'domain' | 'hash' | 'address' | 'cve';
  iocValue: string;
  timestamp: Date;
  description?: string;
}

interface ReportItem {
  id: string;
  title: string;
  type: 'vulnerability' | 'compliance' | 'pentest' | 'audit';
  date: Date;
  status: 'completed' | 'generating' | 'scheduled';
  size?: string;
  tools: string[];
}

// Mock Data
const vulnerabilityData: VulnerabilityStats = {
  critical: 23,
  high: 87,
  medium: 156,
  low: 298,
  info: 412,
};

const riskScore = 67;

const trendData = [
  { day: 'Mon', vulnerabilities: 45, scans: 12, threats: 8 },
  { day: 'Tue', vulnerabilities: 52, scans: 15, threats: 11 },
  { day: 'Wed', vulnerabilities: 38, scans: 10, threats: 6 },
  { day: 'Thu', vulnerabilities: 65, scans: 18, threats: 14 },
  { day: 'Fri', vulnerabilities: 71, scans: 20, threats: 16 },
  { day: 'Sat', vulnerabilities: 48, scans: 14, threats: 9 },
  { day: 'Sun', vulnerabilities: 55, scans: 16, threats: 12 },
];

const severityDistribution = [
  { name: 'Critical', value: 23, color: '#dc2626' },
  { name: 'High', value: 87, color: '#ea580c' },
  { name: 'Medium', value: 156, color: '#ca8a04' },
  { name: 'Low', value: 298, color: '#16a34a' },
  { name: 'Info', value: 412, color: '#6b7280' },
];

const attackChainData = [
  { technique: 'Reconnaissance', coverage: 85, detection: 92 },
  { technique: 'Initial Access', coverage: 78, detection: 88 },
  { technique: 'Execution', coverage: 92, detection: 95 },
  { technique: 'Persistence', coverage: 71, detection: 82 },
  { technique: 'Privilege Escalation', coverage: 68, detection: 79 },
  { technique: 'Defense Evasion', coverage: 75, detection: 84 },
  { technique: 'Credential Access', coverage: 88, detection: 91 },
  { technique: 'Discovery', coverage: 94, detection: 97 },
  { technique: 'Lateral Movement', coverage: 72, detection: 83 },
  { technique: 'Collection', coverage: 81, detection: 89 },
  { technique: 'Exfiltration', coverage: 76, detection: 86 },
  { technique: 'Impact', coverage: 69, detection: 80 },
];

const toolCategories = [
  { id: 'recon', label: 'Reconnaissance', icon: Binoculars, count: 12 },
  { id: 'scanning', label: 'Scanning', icon: ScanLine, count: 18 },
  { id: 'web', label: 'Web Security', icon: Globe, count: 15 },
  { id: 'network', label: 'Network Security', icon: Network, count: 14 },
  { id: 'wireless', label: 'Wireless', icon: Wifi, count: 8 },
  { id: 'iot', label: 'IoT & Embedded', icon: Cpu, count: 10 },
  { id: 'mobile', label: 'Mobile Security', icon: Smartphone, count: 6 },
  { id: 'cloud', label: 'Cloud Security', icon: Cloud, count: 9 },
  { id: 'container', label: 'Container Security', icon: Container, count: 5 },
  { id: 'crypto', label: 'Blockchain & Crypto', icon: Bitcoin, count: 4 },
  { id: 'osint', label: 'OSINT', icon: Search, count: 7 },
  { id: 'malware', label: 'Malware Analysis', icon: Bug, count: 8 },
  { id: 'forensics', label: 'Digital Forensics', icon: MagnifyingGlass, count: 6 },
  { id: 'social', label: 'Social Engineering', icon: Users, count: 5 },
  { id: 'physical', label: 'Physical Security', icon: Lock, count: 4 },
  { id: 'compliance', label: 'Compliance', icon: ShieldCheck, count: 7 },
  { id: 'reporting', label: 'Reporting', icon: FileText, count: 5 },
];

const allTools: ToolStatus[] = [
  // Reconnaissance
  { id: 'nmap', name: 'NMAP Scanner', category: 'recon', status: 'online', icon: Radar },
  { id: 'masscan', name: 'Mass IP Scanner', category: 'recon', status: 'online', icon: Radio },
  { id: 'subfinder', name: 'Subdomain Finder', category: 'recon', status: 'running', icon: Search },
  { id: 'amass', name: 'AMASS Recon', category: 'recon', status: 'online', icon: Globe2 },
  { id: 'theHarvester', name: 'Email Harvester', category: 'recon', status: 'online', icon: Mail },
  { id: 'censys', name: 'Censys Search', category: 'recon', status: 'online', icon: Telescope },
  { id: 'shodan', name: 'Shodan IoT DB', category: 'recon', status: 'online', icon: Satellite },
  { id: 'hunter', name: 'Hunter.io', category: 'recon', status: 'offline', icon: Crosshair },
  { id: 'whois', name: 'WHOIS Lookup', category: 'recon', status: 'online', icon: Search },
  { id: 'dnsdumpster', name: 'DNS Dumpster', category: 'recon', status: 'online', icon: Server },
  { id: 'securitytrails', name: 'Security Trails', category: 'recon', status: 'online', icon: Footprints },
  { id: 'waybackurls', name: 'Wayback URLs', category: 'recon', status: 'online', icon: History },

  // Scanning
  { id: 'vulners', name: 'Vulners Scanner', category: 'scanning', status: 'running', icon: ShieldAlert },
  { id: 'nessus', name: 'Nessus Pro', category: 'scanning', status: 'online', icon: ShieldCheck },
  { id: 'openvas', name: 'OpenVAS', category: 'scanning', status: 'online', icon: Shield },
  { id: 'wpscan', name: 'WPScan', category: 'scanning', status: 'online', icon: WordPress },
  { id: 'joomscan', name: 'JoomScan', category: 'scanning', status: 'offline', icon: FileWarning },
  { id: 'nikto', name: 'Nikto Web Scanner', category: 'scanning', status: 'running', icon: Bug },
  { id: 'dirbuster', name: 'DirBuster', category: 'scanning', status: 'online', icon: FolderOpen },
  { id: 'gobuster', name: 'GoBuster', category: 'scanning', status: 'online', icon: Search },
  { id: 'ffuf', name: 'FFUF Fuzzer', category: 'scanning', status: 'online', icon: Zap },
  { id: 'nuclei', name: 'Nuclei Templates', category: 'scanning', status: 'running', icon: Atom },
  { id: 'httpx', name: 'HTTPX Prober', category: 'scanning', status: 'online', icon: Globe },
  { id: 'aquatone', name: 'Aquatone Screenshot', category: 'scanning', status: 'online', icon: Camera },
  { id: 'whatweb', name: 'WhatWeb', category: 'scanning', status: 'online', icon: Eye },
  { id: 'wafw00f', name: 'WAF Detector', category: 'scanning', status: 'online', icon: ShieldOff },
  { id: 'arjun', name: 'Arjun Param Finder', category: 'scanning', status: 'online', icon: Key },
  { id: 'paramspider', name: 'ParamSpider', category: 'scanning', status: 'online', icon: Spider },
  { id: 'dalfox', name: 'Dalfox XSS', category: 'scanning', status: 'running', icon: AlertTriangle },
  { id: 'jsluice', name: 'JSLuice Extractor', category: 'scanning', status: 'online', icon: Code },

  // Web Security
  { id: 'burp', name: 'Burp Suite', category: 'web', status: 'running', icon: Spider },
  { id: 'owasp-zap', name: 'OWASP ZAP', category: 'web', status: 'online', icon: Bug },
  { id: 'sqlmap', name: 'SQLMap', category: 'web', status: 'online', icon: Database },
  { id: 'xsstrike', name: 'XSStrike', category: 'web', status: 'online', icon: AlertOctagon },
  { id: 'commix', name: 'Commix CMD Inject', category: 'web', status: 'online', icon: Terminal },
  { id: 'ssrf-shooter', name: 'SSRF Shooter', category: 'web', status: 'online', icon: ExternalLink },
  { id: 'corsy', name: 'CORS Misconfig', category: 'web', status: 'online', icon: Link2 },
  { id: 'cr0wn', name: 'Cr0wn Takeover', category: 'web', status: 'online', icon: Anchor },
  { id: 'patternauth', name: 'Pattern Auth Bypass', category: 'web', status: 'online', icon: KeyRound },
  { id: 'jwt-tool', name: 'JWT Tool', category: 'web', status: 'online', icon: Ticket },
  { id: 'graphql-map', name: 'GraphQL Mapper', category: 'web', status: 'online', icon: GitBranch },
  { id: 'arjun-auth', name: 'Arjun Auth Tester', category: 'web', status: 'online', icon: Lock },
  { id: 'open-redirect', name: 'Open Redirect', category: 'web', status: 'online', icon: Navigation },
  { id: 'ssti-detector', name: 'SSTI Detector', category: 'web', status: 'online', icon: Code },
  { id: 'xxe-injector', name: 'XXE Injector', category: 'web', status: 'online', icon: FileCode },

  // Network Security
  { id: 'wireshark', name: 'Wireshark', category: 'network', status: 'online', icon: Network },
  { id: 'tcpdump', name: 'TCPDump', category: 'network', status: 'online', icon: Terminal },
  { id: 'ettercap', name: 'Ettercap MITM', category: 'network', status: 'online', icon: GitBranch },
  { id: 'bettercap', name: 'Bettercap', category: 'network', status: 'running', icon: Zap },
  { id: 'responder', name: 'Responder LLMNR', category: 'network', status: 'online', icon: Radio },
  { id: 'mitmproxy', name: 'MITMProxy', category: 'network', status: 'online', icon: Eye },
  { id: 'bloodhound', name: 'BloodHound AD', category: 'network', status: 'online', icon: Skull },
  { id: 'crackmapexec', name: 'CrackMapExec', category: 'network', status: 'running', icon: Terminal },
  { id: 'impacket', name: 'Impacket Suite', category: 'network', status: 'online', icon: Package },
  { id: 'enum4linux', name: 'Enum4Linux', category: 'network', status: 'online', icon: Linux },
  { id: 'smbclient', name: 'SMBClient', category: 'network', status: 'online', icon: FolderOpen },
  { id: 'hydra', name: 'Hydra Cracker', category: 'network', status: 'running', icon: Key },
  { id: 'john', name: 'John Ripper', category: 'network', status: 'online', icon: KeyRound },
  { id: 'hashcat', name: 'Hashcat GPU', category: 'network', status: 'online', icon: Cpu },

  // Wireless
  { id: 'aircrack-ng', name: 'Aircrack-ng Suite', category: 'wireless', status: 'online', icon: Wifi },
  { id: 'wifite', name: 'Wifite Auto', category: 'wireless', status: 'online', icon: Radio },
  { id: 'reaver', name: 'Reaver WPS', category: 'wireless', status: 'offline', icon: Lock },
  { id: 'bully', name: 'Bully WPS', category: 'wireless', status: 'online', icon: AlertTriangle },
  { id: 'hostapd-wpe', name: 'HostAPD-WPE', category: 'wireless', status: 'online', icon: Router },
  { id: 'kismet', name: 'Kismet Sniffer', category: 'wireless', status: 'running', icon: Radio },
  { id: 'bluetooth-scanner', name: 'BT Scanner', category: 'wireless', status: 'online', icon: Bluetooth },
  { id: 'ubertooth', name: 'Ubertooth', category: 'wireless', status: 'offline', icon: Usb },

  // IoT & Embedded
  { id: 'firmware-analyzer', name: 'Firmware Analyzer', category: 'iot', status: 'online', icon: Cpu },
  { id: 'binwalk', name: 'BinWalk Extractor', category: 'iot', status: 'online', icon: Package },
  { id: 'qemu-emulator', name: 'QEMU Emulator', category: 'iot', status: 'online', icon: Monitor },
  { id: 'ghidra', name: 'Ghidra RE', category: 'iot', status: 'online', icon: Code },
  { id: 'ida-pro', name: 'IDA Pro', category: 'iot', status: 'offline', icon: Bug },
  { id: 'radare2', name: 'r2 RE Framework', category: 'iot', status: 'online', icon: Terminal },
  { id: 'iot-scanner', name: 'IoT Scanner', category: 'iot', status: 'running', icon: Wifi },
  { id: 'shodan-iot', name: 'Shodan IoT', category: 'iot', status: 'online', icon: Satellite },
  { id: 'can-bus', name: 'CAN Bus Analyzer', category: 'iot', status: 'online', icon: Car },
  { id: 'modbus-scanner', name: 'Modbus Scanner', category: 'iot', status: 'online', icon: Server },

  // Mobile Security
  { id: 'mobSF', name: 'MobSF Static', category: 'mobile', status: 'online', icon: Smartphone },
  { id: 'frida', name: 'Frida Dynamic', category: 'mobile', status: 'running', icon: Zap },
  { id: 'objection', name: 'Objection Toolkit', category: 'mobile', status: 'online', icon: AlertTriangle },
  { id: 'drozer', name: 'Drozer Framework', category: 'mobile', status: 'online', icon: Android },
  { id: 'apktool', name: 'APKTool Decompiler', category: 'mobile', status: 'online', icon: Package },
  { id: 'jd-gui', name: 'JD-GUI Java', category: 'mobile', status: 'online', icon: Coffee },

  // Cloud Security
  { id: 'pacu', name: 'Pacu AWS', category: 'cloud', status: 'online', icon: Cloud },
  { id: ' ScoutSuite', name: 'ScoutSuite Multi', category: 'cloud', status: 'running', icon: CloudCog },
  { id: 'prowler', name: 'Prowler AWS', category: 'cloud', status: 'online', icon: CloudUpload },
  { id: 'cloudsploit', name: 'CloudSploit', category: 'cloud', status: 'online', icon: CloudDownload },
  { id: 'security-hub', name: 'Security Hub', category: 'cloud', status: 'online', icon: ShieldCheck },
  { id: 'terraform-scan', name: 'Terraform Scan', category: 'cloud', status: 'online', icon: Layers },
  { id: 'checkov', name: 'Checkov IaC', category: 'cloud', status: 'online', icon: CheckSquare },
  { id: 'trivy', name: 'Trivy Scanner', category: 'cloud', status: 'running', icon: ShieldAlert },
  { id: 'kubescape', name: 'Kubescape K8s', category: 'cloud', status: 'online', icon: Container },

  // Container Security
  { id: 'docker-bench', name: 'Docker Bench', category: 'container', status: 'online', icon: DockerIcon },
  { id: 'clamav', name: 'ClamAV Malware', category: 'container', status: 'online', icon: Shield },
  { id: 'trivy-container', name: 'Trivy Container', category: 'container', status: 'running', icon: Container },
  { id: 'snyk', name: 'Snyk Container', category: 'container', status: 'online', icon: ShieldCheck },
  { id: 'anchore', name: 'Anchore Engine', category: 'container', status: 'online', icon: Package },

  // Blockchain & Crypto
  { id: 'eth-tx-analyzer', name: 'ETH Tx Analyzer', category: 'crypto', status: 'online', icon: Coins },
  { id: 'bitcoin-tracker', name: 'Bitcoin Tracker', category: 'crypto', status: 'running', icon: Bitcoin },
  { id: 'smart-contract-audit', name: 'Smart Contract Audit', category: 'crypto', status: 'online', icon: FileCode },
  { id: 'token-tracker', name: 'Token Tracker', category: 'crypto', status: 'online', icon: Wallet },

  // OSINT
  { id: 'maltego', name: 'Maltego CE', category: 'osint', status: 'online', icon: Network },
  { id: 'thehive', name: 'TheHive Intel', category: 'osint', status: 'running', icon: Bee },
  { id: 'cortex', name: 'Cortex Analyzers', category: 'osint', status: 'online', icon: Cpu },
  { id: 'spiderfoot', name: 'SpiderFoot', category: 'osint', status: 'online', icon: Spider },
  { id: 'recon-ng', name: 'Recon-ng Framework', category: 'osint', status: 'online', icon: Terminal },
  { id: 'ghunt', name: 'GHunt Google', category: 'osint', status: 'online', icon: Search },
  { id: 'sherlock', name: 'Sherlock Username', category: 'osint', status: 'online', icon: User },

  // Malware Analysis
  { id: ' cuckoo', name: 'Cuckoo Sandbox', category: 'malware', status: 'online', icon: Bird },
  { id: 'joey', name: 'Joe Sandbox', category: 'malware', status: 'running', icon: Box },
  { id: 'any-run', name: 'ANY.RUN', category: 'malware', status: 'online', icon: Play },
  { id: 'virustotal', name: 'VirusTotal API', category: 'malware', status: 'online', icon: ShieldAlert },
  { id: 'hybrid-analysis', name: 'Hybrid Analysis', category: 'malware', status: 'online', icon: FlaskConical },
  { id: 'peframe', name: 'PE Frame', category: 'malware', status: 'online', icon: Frame },
  { id: 'pestudio', name: 'PE Studio', category: 'malware', status: 'online', icon: Monitor },
  { id: 'die-detect', name: 'Detect It Easy', category: 'malware', status: 'online', icon: Search },

  // Digital Forensics
  { id: 'autopsy', name: 'Autopsy', category: 'forensics', status: 'online', icon: Search },
  { id: 'volatility', name: 'Volatility RAM', category: 'forensics', status: 'running', icon: MemoryStick },
  { id: 'bulk-extractor', name: 'Bulk Extractor', category: 'forensics', status: 'online', icon: HardDrive },
  { id: 'photoRec', name: 'PhotoRec Recovery', category: 'forensics', status: 'online', icon: Image },
  { id: 'sleuth-kit', name: 'Sleuth Kit', category: 'forensics', status: 'online', icon: MagnifyingGlass },
  { id: 'fiwalk', name: 'FiWalk DFIR', category: 'forensics', status: 'online', icon: Footprints },

  // Social Engineering
  { id: 'gophish', name: 'Gophish Platform', category: 'social', status: 'online', icon: Fish },
  { id: 'king-phisher', name: 'King Phisher', category: 'social', status: 'online', icon: Crown },
  { id: 'setoolkit', name: 'Social Engineer TK', category: 'social', status: 'online', icon: Wrench },
  { id: 'evilginx2', name: 'Evilginx2 Phishing', category: 'social', status: 'running', icon: Link2 },
  { id: 'hidden-eye', name: 'Hidden Eye', category: 'social', status: 'online', icon: Eye },

  // Physical Security
  { id: 'proxmark3', name: 'Proxmark3 RFID', category: 'physical', status: 'online', icon: Radio },
  { id: 'chameleon-ultra', name: 'Chameleon Ultra', category: 'physical', status: 'online', icon: CreditCard },
  { id: 'flipper-zero', name: 'Flipper Zero', category: 'physical', status: 'running', icon: Gamepad2 },
  { id: 'usb-ducky', name: 'USB Rubber Ducky', category: 'physical', status: 'online', icon: Usb },

  // Compliance
  { id: 'pci-dss-scanner', name: 'PCI-DSS Scanner', category: 'compliance', status: 'online', icon: CreditCard },
  { id: 'hipaa-checker', name: 'HIPAA Checker', category: 'compliance', status: 'running', icon: Heart },
  { id: 'gdpr-auditor', name: 'GDPR Auditor', category: 'compliance', status: 'online', icon: Scale },
  { id: 'soc2-assessor', name: 'SOC2 Assessor', category: 'compliance', status: 'online', icon: ShieldCheck },
  { id: 'iso27001', name: 'ISO 27001 Audit', category: 'compliance', status: 'online', icon: FileText },
  { id: 'nist-csf', name: 'NIST CSF Mapper', category: 'compliance', status: 'online', icon: BarChart3 },
  { id: 'cis-benchmarks', name: 'CIS Benchmarks', category: 'compliance', status: 'online', icon: CheckSquare },

  // Reporting
  { id: 'report-gen', name: 'Report Generator', category: 'reporting', status: 'online', icon: FileText },
  { id: 'pdf-export', name: 'PDF Export', category: 'reporting', status: 'online', icon: FileDown },
  { id: 'exec-summary', name: 'Executive Summary', category: 'reporting', status: 'running', icon: LayoutDashboard },
  { id: 'technical-report', name: 'Technical Report', category: 'reporting', status: 'online', icon: Code },
  { id: 'compliance-report', name: 'Compliance Report', category: 'reporting', status: 'online', icon: ShieldCheck },
];

const favoriteTools = ['nmap', 'burp', 'sqlmap', 'wireshark', 'nuclei', 'hydra'];
const recentlyUsedTools = ['nuclei', 'httpx', 'subfinder', 'nikto', 'wpscan'];

const mockActivities: ActivityItem[] = [
  { id: '1', type: 'scan', severity: 'info', message: 'Nuclei scan completed on target.com', tool: 'nuclei', timestamp: new Date(Date.now() - 120000), details: '12 templates executed, 3 findings' },
  { id: '2', type: 'finding', severity: 'critical', message: 'SQL Injection found in /api/users endpoint', tool: 'sqlmap', timestamp: new Date(Date.now() - 300000), details: 'CVE-2024-1234, CVSS 9.8' },
  { id: '3', type: 'alert', severity: 'high', message: 'Brute force attack detected from 192.168.1.100', tool: 'hydra', timestamp: new Date(Date.now() - 600000), details: '500+ attempts in 5 minutes' },
  { id: '4', type: 'action', severity: 'medium', message: 'Report generated for client ABC Corp', tool: 'report-gen', timestamp: new Date(Date.now() - 900000), details: 'Vulnerability Assessment v2.1' },
  { id: '5', type: 'scan', severity: 'info', message: 'Subdomain enumeration started for example.com', tool: 'subfinder', timestamp: new Date(Date.now() - 1200000), details: 'Using passive sources only' },
  { id: '6', type: 'finding', severity: 'high', message: 'XSS vulnerability in contact form', tool: 'xsstrike', timestamp: new Date(Date.now() - 1800000), details: 'Stored XSS via name parameter' },
  { id: '7', type: 'alert', severity: 'critical', message: 'Ransomware IOC detected in network traffic', tool: 'virustotal', timestamp: new Date(Date.now() - 2400000), details: 'LockBit 3.0 signature match' },
  { id: '8', type: 'action', severity: 'low', message: 'Tool configuration updated', tool: 'settings', timestamp: new Date(Date.now() - 3000000), details: 'Nuclei templates refreshed' },
  { id: '9', type: 'scan', severity: 'info', message: 'Port scan completed on 10.0.0.0/24', tool: 'nmap', timestamp: new Date(Date.now() - 3600000), details: '256 hosts scanned, 89 open ports' },
  { id: '10', type: 'finding', severity: 'medium', message: 'Outdated WordPress version detected', tool: 'wpscan', timestamp: new Date(Date.now() - 4200000), details: 'WP 5.9 (current: 6.4)' },
  { id: '11', type: 'alert', severity: 'high', message: 'Dark web credential leak detected', tool: 'darkweb-scanner', timestamp: new Date(Date.now() - 4800000), details: 'user@company.com found in breach' },
  { id: '12', type: 'action', severity: 'medium', message: 'Scheduled scan initiated', tool: 'scheduler', timestamp: new Date(Date.now() - 5400000), details: 'Weekly compliance scan' },
];

const mockThreats: ThreatIntel[] = [
  { id: '1', source: 'cve', title: 'Apache Log4j Remote Code Execution', severity: 'critical', iocType: 'cve', iocValue: 'CVE-2021-44228', timestamp: new Date(), description: 'Critical RCE vulnerability in Log4j logging library' },
  { id: '2', source: 'osint', title: 'APT29 Infrastructure Update', severity: 'high', iocType: 'ip', iocValue: '185.141.63.90', timestamp: new Date(Date.now() - 3600000), description: 'New C2 server associated with Cozy Bear' },
  { id: '3', source: 'darkweb', title: 'Stolen Credentials Marketplace', severity: 'high', iocType: 'domain', iocValue: 'leakedcreds[.]onion', timestamp: new Date(Date.now() - 7200000), description: 'Enterprise credentials being sold' },
  { id: '4', source: 'crypto', title: 'Crypto Mixing Service Detected', severity: 'medium', iocType: 'address', iocValue: '0x742d35Cc6634C0532925a3b844Bc9e7595f... ', timestamp: new Date(Date.now() - 10800000), description: 'Suspicious ETH mixing activity' },
  { id: '5', source: 'cve', title: 'Spring4Shell RCE', severity: 'critical', iocType: 'cve', iocValue: 'CVE-2022-22965', timestamp: new Date(Date.now() - 14400000) },
  { id: '6', source: 'osint', title: 'Emotet Botnet Resurgence', severity: 'critical', iocType: 'hash', iocValue: 'a1b2c3d4e5f6...', timestamp: new Date(Date.now() - 18000000), description: 'New malware samples detected' },
  { id: '7', source: 'darkweb', title: 'Zero-Day Exploit Sale', severity: 'high', iocType: 'domain', iocValue: 'exploitmarket[.]onion', timestamp: new Date(Date.now() - 21600000) },
  { id: '8', source: 'crypto', title: 'Rug Pull Detection', severity: 'medium', iocType: 'address', iocValue: '0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B', timestamp: new Date(Date.now() - 25200000) },
];

const mockReports: ReportItem[] = [
  { id: '1', title: 'Q4 2024 Vulnerability Assessment', type: 'vulnerability', date: new Date(Date.now() - 86400000), status: 'completed', size: '2.4 MB', tools: ['nmap', 'nessus', 'nuclei'] },
  { id: '2', title: 'PCI-DSS Compliance Audit', type: 'compliance', date: new Date(Date.now() - 172800000), status: 'completed', size: '1.8 MB', tools: ['pci-dss-scanner', 'checkov'] },
  { id: '3', title: 'External Pentest Report', type: 'pentest', date: new Date(Date.now() - 259200000), status: 'completed', size: '5.2 MB', tools: ['burp', 'sqlmap', 'metasploit'] },
  { id: '4', title: 'Monthly Security Summary', type: 'audit', date: new Date(), status: 'generating', tools: ['all'] },
  { id: '5', title: 'Cloud Infrastructure Review', type: 'audit', date: new Date(Date.now() + 864000000), status: 'scheduled', tools: ['pacu', 'prowler', 'trivy'] },
  { id: '6', title: 'IoT Device Security Assessment', type: 'vulnerability', date: new Date(Date.now() + 1728000000), status: 'scheduled', tools: ['firmware-analyzer', 'binwalk', 'qemu-emulator'] },
];

const chartConfig = {
  vulnerabilities: { label: 'Vulnerabilities', color: '#ef4444' },
  scans: { label: 'Scans', color: '#3b82f6' },
  threats: { label: 'Threats', color: '#f59e0b' },
  coverage: { label: 'Coverage %', color: '#22c55e' },
  detection: { label: 'Detection %', color: '#8b5cf6' },
} satisfies ChartConfig;

// Helper Components
function SeverityBadge({ severity }: { severity: string }) {
  const variants: Record<string, 'destructive' | 'default' | 'secondary' | 'outline'> = {
    critical: 'destructive',
    high: 'destructive',
    medium: 'secondary',
    low: 'outline',
    info: 'outline',
  };
  
  const colors: Record<string, string> = {
    critical: 'bg-red-500/20 text-red-400 border-red-500/50',
    high: 'bg-orange-500/20 text-orange-400 border-orange-500/50',
    medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/50',
    low: 'bg-green-500/20 text-green-400 border-green-500/50',
    info: 'bg-blue-500/20 text-blue-400 border-blue-500/50',
  };

  return (
    <Badge variant={variants[severity] || 'outline'} className={colors[severity] || ''}>
      {severity.toUpperCase()}
    </Badge>
  );
}

function StatusIndicator({ status }: { status: string }) {
  const config: Record<string, { color: string; pulse: boolean; label: string }> = {
    online: { color: 'bg-green-500', pulse: false, label: 'Online' },
    offline: { color: 'bg-gray-500', pulse: false, label: 'Offline' },
    running: { color: 'bg-blue-500', pulse: true, label: 'Running' },
    error: { color: 'bg-red-500', pulse: true, label: 'Error' },
  };
  
  const { color, pulse, label } = config[status] || config.offline;

  return (
    <div className="flex items-center gap-1.5">
      <span className={`relative flex h-2 w-2 ${pulse ? 'animate-pulse' : ''}`}>
        <span className={`absolute inline-flex h-full w-full rounded-full opacity-75 ${color}`} />
        <span className={`relative inline-flex rounded-full h-2 w-2 ${color}`} />
      </span>
      <span className="text-xs text-muted-foreground">{label}</span>
    </div>
  );
}

function RiskScoreGauge({ score }: { score: number }) {
  const getColor = (score: number) => {
    if (score >= 80) return 'text-red-500';
    if (score >= 60) return 'text-orange-500';
    if (score >= 40) return 'text-yellow-500';
    return 'text-green-500';
  };

  const getBgColor = (score: number) => {
    if (score >= 80) return 'stroke-red-500';
    if (score >= 60) return 'stroke-orange-500';
    if (score >= 40) return 'stroke-yellow-500';
    return 'stroke-green-500';
  };

  const circumference = 2 * Math.PI * 54;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  return (
    <div className="relative flex items-center justify-center">
      <svg className="transform -rotate-90 w-36 h-36">
        <circle cx="72" cy="72" r="54" stroke="currentColor" strokeWidth="8" fill="none" className="text-muted/30" />
        <circle 
          cx="72" 
          cy="72" 
          r="54" 
          stroke="currentColor" 
          strokeWidth="8" 
          fill="none"
          className={getBgColor(score)}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          style={{ transition: 'stroke-dashoffset 1s ease-in-out' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className={`text-3xl font-bold ${getColor(score)}`}>{score}</span>
        <span className="text-xs text-muted-foreground">Risk Score</span>
      </div>
    </div>
  );
}

// Main Component
export default function UnifiedDashboard() {
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState('all');
  const [activeTab, setActiveTab] = useState('overview');
  const [activities, setActivities] = useState(mockActivities);
  const [collapsedSections, setCollapsedSections] = useState<Set<string>>(new Set());
  const [filteredTools, setFilteredTools] = useState(allTools);

  // Simulate live activity updates
  useEffect(() => {
    const interval = setInterval(() => {
      const newActivity: ActivityItem = {
        id: Date.now().toString(),
        type: ['scan', 'finding', 'alert', 'action'][Math.floor(Math.random() * 4)] as ActivityItem['type'],
        severity: ['critical', 'high', 'medium', 'low', 'info'][Math.floor(Math.random() * 5)] as ActivityItem['severity'],
        message: [
          'New vulnerability discovered',
          'Scan completed successfully',
          'Threat detected and blocked',
          'Configuration updated',
          'Report generated',
          'Credentials rotated',
          'Patch deployed',
          'Backup completed',
        ][Math.floor(Math.random() * 8)],
        tool: allTools[Math.floor(Math.random() * allTools.length)].name,
        timestamp: new Date(),
      };
      
      setActivities(prev => [newActivity, ...prev.slice(0, 19)]);
    }, 15000);

    return () => clearInterval(interval);
  }, []);

  // Filter tools based on search and category
  useEffect(() => {
    let filtered = allTools;
    
    if (selectedCategory !== 'all') {
      filtered = filtered.filter(t => t.category === selectedCategory);
    }
    
    if (searchQuery) {
      filtered = filtered.filter(t => 
        t.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        t.category.toLowerCase().includes(searchQuery.toLowerCase())
      );
    }
    
    setFilteredTools(filtered);
  }, [searchQuery, selectedCategory]);

  const toggleSection = (sectionId: string) => {
    setCollapsedSections(prev => {
      const next = new Set(prev);
      if (next.has(sectionId)) {
        next.delete(sectionId);
      } else {
        next.add(sectionId);
      }
      return next;
    });
  };

  const totalAssets = 12847;
  const activeScans = 8;
  const totalFindings = vulnerabilityData.critical + vulnerabilityData.high + vulnerabilityData.medium + vulnerabilityData.low;

  return (
    <div className="min-h-screen bg-background p-4 md:p-6 space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold flex items-center gap-3">
            <Crosshair className="h-8 w-8 text-primary" />
            SECURITI Command Center
          </h1>
          <p className="text-muted-foreground mt-1">Unified Security Operations Dashboard</p>
        </div>
        <div className="flex items-center gap-3">
          <Button variant="outline" size="sm" className="gap-2">
            <RefreshCw className="h-4 w-4" />
            Refresh All
          </Button>
          <Button size="sm" className="gap-2">
            <Play className="h-4 w-4" />
            Quick Scan
          </Button>
          <Button variant="outline" size="icon" className="relative">
            <Bell className="h-4 w-4" />
            <span className="absolute -top-1 -right-1 h-3 w-3 bg-destructive rounded-full animate-pulse" />
          </Button>
        </div>
      </div>

      {/* Main Content */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
        <TabsList className="grid grid-cols-4 lg:grid-cols-7 w-full">
          <TabsTrigger value="overview" className="gap-1.5">
            <LayoutDashboard className="h-4 w-4 hidden sm:inline" />
            Overview
          </TabsTrigger>
          <TabsTrigger value="tools" className="gap-1.5">
            <Grid3X3 className="h-4 w-4 hidden sm:inline" />
            Tools
          </TabsTrigger>
          <TabsTrigger value="correlation" className="gap-1.5">
            <GitBranch className="h-4 w-4 hidden sm:inline" />
            Correlation
          </TabsTrigger>
          <TabsTrigger value="threats" className="gap-1.5">
            <ShieldAlert className="h-4 w-4 hidden sm:inline" />
            Threats
          </TabsTrigger>
          <TabsTrigger value="activity" className="gap-1.5">
            <Activity className="h-4 w-4 hidden sm:inline" />
            Activity
          </TabsTrigger>
          <TabsTrigger value="reports" className="gap-1.5">
            <FileText className="h-4 w-4 hidden sm:inline" />
            Reports
          </TabsTrigger>
          <TabsTrigger value="search" className="gap-1.5">
            <Search className="h-4 w-4 hidden sm:inline" />
            Search
          </TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-6">
          {/* Executive Summary Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-6 gap-4">
            <Card className="bg-gradient-to-br from-blue-500/10 to-blue-600/5 border-blue-500/20">
              <CardContent className="p-4 pt-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-muted-foreground">Total Assets</p>
                    <p className="text-2xl font-bold mt-1">{totalAssets.toLocaleString()}</p>
                  </div>
                  <div className="p-2 bg-blue-500/20 rounded-lg">
                    <Server className="h-5 w-5 text-blue-500" />
                  </div>
                </div>
                <div className="flex items-center gap-1 mt-2 text-xs text-green-500">
                  <TrendingUp className="h-3 w-3" />
                  <span>+12% this month</span>
                </div>
              </CardContent>
            </Card>

            <Card className="bg-gradient-to-br from-purple-500/10 to-purple-600/5 border-purple-500/20">
              <CardContent className="p-4 pt-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-muted-foreground">Active Scans</p>
                    <p className="text-2xl font-bold mt-1">{activeScans}</p>
                  </div>
                  <div className="p-2 bg-purple-500/20 rounded-lg">
                    <ScanLine className="h-5 w-5 text-purple-500" />
                  </div>
                </div>
                <div className="flex items-center gap-1 mt-2 text-xs text-blue-500">
                  <Minus className="h-3 w-3" />
                  <span>3 queued</span>
                </div>
              </CardContent>
            </Card>

            <Card className="bg-gradient-to-br from-red-500/10 to-red-600/5 border-red-500/20">
              <CardContent className="p-4 pt-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-muted-foreground">Critical Vulns</p>
                    <p className="text-2xl font-bold mt-1 text-red-500">{vulnerabilityData.critical}</p>
                  </div>
                  <div className="p-2 bg-red-500/20 rounded-lg">
                    <AlertOctagon className="h-5 w-5 text-red-500" />
                  </div>
                </div>
                <div className="flex items-center gap-1 mt-2 text-xs text-red-500">
                  <ArrowUpRight className="h-3 w-3" />
                  <span>+5 this week</span>
                </div>
              </CardContent>
            </Card>

            <Card className="bg-gradient-to-br from-orange-500/10 to-orange-600/5 border-orange-500/20">
              <CardContent className="p-4 pt-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-muted-foreground">High Severity</p>
                    <p className="text-2xl font-bold mt-1 text-orange-500">{vulnerabilityData.high}</p>
                  </div>
                  <div className="p-2 bg-orange-500/20 rounded-lg">
                    <AlertTriangle className="h-5 w-5 text-orange-500" />
                  </div>
                </div>
                <div className="flex items-center gap-1 mt-2 text-xs text-green-500">
                  <ArrowDownRight className="h-3 w-3" />
                  <span>-12 this week</span>
                </div>
              </CardContent>
            </Card>

            <Card className="bg-gradient-to-br from-yellow-500/10 to-yellow-600/5 border-yellow-500/20">
              <CardContent className="p-4 pt-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-muted-foreground">Medium/Low</p>
                    <p className="text-2xl font-bold mt-1 text-yellow-500">{vulnerabilityData.medium + vulnerabilityData.low}</p>
                  </div>
                  <div className="p-2 bg-yellow-500/20 rounded-lg">
                    <Shield className="h-5 w-5 text-yellow-500" />
                  </div>
                </div>
                <div className="flex items-center gap-1 mt-2 text-xs text-muted-foreground">
                  <Info className="h-3 w-3" />
                  <span>{vulnerabilityData.info} informational</span>
                </div>
              </CardContent>
            </Card>

            <Card className="bg-gradient-to-br from-emerald-500/10 to-emerald-600/5 border-emerald-500/20">
              <CardContent className="p-4 pt-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-muted-foreground">Risk Score</p>
                    <p className="text-xl font-bold mt-1 text-emerald-500">{riskScore}/100</p>
                  </div>
                  <div className="p-2 bg-emerald-500/20 rounded-lg">
                    <ShieldCheck className="h-5 w-5 text-emerald-500" />
                  </div>
                </div>
                <Progress value={100 - riskScore} className="mt-2 h-1.5" />
              </CardContent>
            </Card>
          </div>

          {/* Charts Row */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Trend Chart */}
            <Card className="lg:col-span-2">
              <CardHeader className="pb-2">
                <CardTitle className="text-base flex items-center gap-2">
                  <TrendingUp className="h-4 w-4" />
                  7-Day Security Trends
                </CardTitle>
                <CardDescription>Vulnerabilities, scans, and threat detections over time</CardDescription>
              </CardHeader>
              <CardContent>
                <ChartContainer config={chartConfig} className="h-[280px] w-full">
                  <AreaChart data={trendData}>
                    <CartesianGrid strokeDasharray="3 3" className="stroke-border/50" />
                    <XAxis dataKey="day" className="text-xs" tickLine={false} axisLine={false} />
                    <YAxis className="text-xs" tickLine={false} axisLine={false} />
                    <ChartTooltip content={<ChartTooltipContent />} />
                    <Area
                      type="monotone"
                      dataKey="vulnerabilities"
                      stackId="1"
                      stroke="var(--color-vulnerabilities)"
                      fill="var(--color-vulnerabilities)"
                      fillOpacity={0.3}
                      strokeWidth={2}
                    />
                    <Area
                      type="monotone"
                      dataKey="scans"
                      stackId="2"
                      stroke="var(--color-scans)"
                      fill="var(--color-scans)"
                      fillOpacity={0.3}
                      strokeWidth={2}
                    />
                    <Area
                      type="monotone"
                      dataKey="threats"
                      stackId="3"
                      stroke="var(--color-threats)"
                      fill="var(--color-threats)"
                      fillOpacity={0.3}
                      strokeWidth={2}
                    />
                  </AreaChart>
                </ChartContainer>
              </CardContent>
            </Card>

            {/* Risk Score & Severity Distribution */}
            <div className="space-y-6">
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base flex items-center gap-2">
                    <Target className="h-4 w-4" />
                    Overall Risk Score
                  </CardTitle>
                </CardHeader>
                <CardContent className="flex justify-center">
                  <RiskScoreGauge score={riskScore} />
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base flex items-center gap-2">
                    <PieChartIcon className="h-4 w-4" />
                    Severity Distribution
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <ChartContainer config={{}} className="h-[160px] w-full">
                    <PieChart>
                      <Pie
                        data={severityDistribution}
                        cx="50%"
                        cy="50%"
                        innerRadius={40}
                        outerRadius={70}
                        paddingAngle={2}
                        dataKey="value"
                      >
                        {severityDistribution.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.color} />
                        ))}
                      </Pie>
                      <ChartTooltip content={<ChartTooltipContent />} />
                    </PieChart>
                  </ChartContainer>
                  <div className="grid grid-cols-3 gap-2 mt-2">
                    {severityDistribution.slice(0, 3).map((item) => (
                      <div key={item.name} className="flex items-center gap-1.5 text-xs">
                        <span className="w-2 h-2 rounded-full" style={{ backgroundColor: item.color }} />
                        <span className="text-muted-foreground">{item.name}</span>
                        <span className="font-medium ml-auto">{item.value}</span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>
          </div>

          {/* Tools Status Grid */}
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-base flex items-center gap-2">
                  <Grid3X3 className="h-4 w-4" />
                  Tools Status Overview
                </CardTitle>
                <Button variant="ghost" size="sm" onClick={() => setActiveTab('tools')}>
                  View All <ChevronRight className="h-4 w-4 ml-1" />
                </Button>
              </div>
              <CardDescription>Real-time status of security tools across categories</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-3">
                {toolCategories.map((category) => {
                  const categoryTools = allTools.filter(t => t.category === category.id);
                  const onlineCount = categoryTools.filter(t => t.status === 'online' || t.status === 'running').length;
                  
                  return (
                    <div
                      key={category.id}
                      className="p-3 rounded-lg border bg-card hover:bg-accent/50 transition-colors cursor-pointer"
                      onClick={() => { setSelectedCategory(category.id); setActiveTab('tools'); }}
                    >
                      <div className="flex items-center justify-between mb-2">
                        <category.icon className="h-4 w-4 text-muted-foreground" />
                        <StatusIndicator status={onlineCount > 0 ? 'online' : 'offline'} />
                      </div>
                      <p className="text-xs font-medium truncate">{category.label}</p>
                      <p className="text-xs text-muted-foreground">{onlineCount}/{category.count} active</p>
                    </div>
                  );
                })}
              </div>
            </CardContent>
          </Card>

          {/* Quick Stats Row */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {/* Recent Critical Findings */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <AlertOctagon className="h-4 w-4 text-red-500" />
                  Critical Findings
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {mockActivities.filter(a => a.severity === 'critical').slice(0, 4).map((activity) => (
                  <div key={activity.id} className="flex items-start gap-3 p-2 rounded-lg bg-destructive/5 border border-destructive/10">
                    <AlertOctagon className="h-4 w-4 text-red-500 mt-0.5 shrink-0" />
                    <div className="min-w-0">
                      <p className="text-sm font-medium truncate">{activity.message}</p>
                      <p className="text-xs text-muted-foreground">{activity.tool} • {formatTimeAgo(activity.timestamp)}</p>
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>

            {/* Top Active Tools */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Zap className="h-4 w-4 text-yellow-500" />
                  Most Active Tools
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {allTools.filter(t => t.status === 'running').slice(0, 5).map((tool) => (
                  <div key={tool.id} className="flex items-center justify-between p-2 rounded-lg bg-accent/30">
                    <div className="flex items-center gap-2">
                      <tool.icon className="h-4 w-4 text-primary" />
                      <span className="text-sm font-medium">{tool.name}</span>
                    </div>
                    <StatusIndicator status="running" />
                  </div>
                ))}
                {allTools.filter(t => t.status === 'running').length === 0 && (
                  <p className="text-sm text-muted-foreground text-center py-4">No tools currently running</p>
                )}
              </CardContent>
            </Card>

            {/* Quick Actions */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Play className="h-4 w-4 text-green-500" />
                  Quick Actions
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                <Button variant="outline" className="w-full justify-start gap-2" size="sm">
                  <ScanLine className="h-4 w-4" />
                  Start Full Network Scan
                </Button>
                <Button variant="outline" className="w-full justify-start gap-2" size="sm">
                  <Globe className="h-4 w-4" />
                  Launch Web Assessment
                </Button>
                <Button variant="outline" className="w-full justify-start gap-2" size="sm">
                  <FileText className="h-4 w-4" />
                  Generate Compliance Report
                </Button>
                <Button variant="outline" className="w-full justify-start gap-2" size="sm">
                  <RefreshCw className="h-4 w-4" />
                  Update Threat Intelligence
                </Button>
                <Button variant="outline" className="w-full justify-start gap-2" size="sm">
                  <Settings className="h-4 w-4" />
                  Configure Scheduled Tasks
                </Button>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Tools Tab - Quick Launch Grid */}
        <TabsContent value="tools" className="space-y-6">
          {/* Search and Filters */}
          <Card>
            <CardContent className="p-4">
              <div className="flex flex-col md:flex-row gap-4">
                <div className="relative flex-1">
                  <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search tools by name or category..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-10"
                  />
                </div>
                <Select value={selectedCategory} onValueChange={setSelectedCategory}>
                  <SelectTrigger className="w-full md:w-[200px]">
                    <SelectValue placeholder="All Categories" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Categories</SelectItem>
                    {toolCategories.map((cat) => (
                      <SelectItem key={cat.id} value={cat.id}>{cat.label}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Button variant="outline" size="icon">
                  <Filter className="h-4 w-4" />
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* Favorite Tools */}
          {!searchQuery && selectedCategory === 'all' && (
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Star className="h-4 w-4 text-yellow-500" />
                  Favorite Tools
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
                  {favoriteTools.map((toolId) => {
                    const tool = allTools.find(t => t.id === toolId);
                    if (!tool) return null;
                    return (
                      <ToolCard key={tool.id} tool={tool} isFavorite />
                    );
                  })}
                </div>
              </CardContent>
            </Card>
          )}

          {/* Recently Used */}
          {!searchQuery && selectedCategory === 'all' && (
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Clock className="h-4 w-4 text-blue-500" />
                  Recently Used
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-3">
                  {recentlyUsedTools.map((toolId) => {
                    const tool = allTools.find(t => t.id === toolId);
                    if (!tool) return null;
                    return (
                      <ToolCard key={tool.id} tool={tool} />
                    );
                  })}
                </div>
              </CardContent>
            </Card>
          )}

          {/* All Tools Grid */}
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-base flex items-center gap-2">
                  <LayoutGrid className="h-4 w-4" />
                  All Tools ({filteredTools.length})
                </CardTitle>
                <div className="flex items-center gap-2 text-sm text-muted-foreground">
                  <span className="flex items-center gap-1">
                    <span className="w-2 h-2 rounded-full bg-green-500" /> Online
                  </span>
                  <span className="flex items-center gap-1">
                    <span className="w-2 h-2 rounded-full bg-blue-500 animate-pulse" /> Running
                  </span>
                  <span className="flex items-center gap-1">
                    <span className="w-2 h-2 rounded-full bg-gray-500" /> Offline
                  </span>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 2xl:grid-cols-5 gap-3">
                {filteredTools.map((tool) => (
                  <ToolCard key={tool.id} tool={tool} />
                ))}
              </div>
              {filteredTools.length === 0 && (
                <div className="text-center py-12 text-muted-foreground">
                  <Search className="h-12 w-12 mx-auto mb-4 opacity-50" />
                  <p>No tools found matching your criteria</p>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Correlation Tab */}
        <TabsContent value="correlation" className="space-y-6">
          {/* Attack Chain Coverage */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-base flex items-center gap-2">
                <Target className="h-4 w-4" />
                MITRE ATT&CK Coverage Matrix
              </CardTitle>
              <CardDescription>Coverage and detection capabilities across attack techniques</CardDescription>
            </CardHeader>
            <CardContent>
              <ChartContainer config={chartConfig} className="h-[350px] w-full">
                <RadarChart data={attackChainData}>
                  <PolarGrid className="stroke-border/50" />
                  <PolarAngleAxis dataKey="technique" className="text-xs" tick={{ fontSize: 10 }} />
                  <PolarRadiusAxis angle={30} domain={[0, 100]} className="text-xs" />
                  <Radar
                    name="Coverage"
                    dataKey="coverage"
                    stroke="var(--color-coverage)"
                    fill="var(--color-coverage)"
                    fillOpacity={0.3}
                    strokeWidth={2}
                  />
                  <Radar
                    name="Detection"
                    dataKey="detection"
                    stroke="var(--color-detection)"
                    fill="var(--color-detection)"
                    fillOpacity={0.2}
                    strokeWidth={2}
                  />
                  <ChartTooltip content={<ChartTooltipContent />} />
                </RadarChart>
              </ChartContainer>
            </CardContent>
          </Card>

          {/* Tool Correlation Matrix */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <GitBranch className="h-4 w-4" />
                  Tool Dependency Graph
                </CardTitle>
                <CardDescription>How tools relate and share data</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {[
                    { source: 'NMAP', targets: ['Nuclei', 'Nikto', 'SQLMap'], strength: 'strong' },
                    { source: 'Subfinder', targets: ['HTTPX', 'Nuclei', 'Aquatone'], strength: 'strong' },
                    { source: 'Nuclei', targets: ['Report Generator', 'Alert System'], strength: 'medium' },
                    { source: 'Burp Suite', targets: ['SQLMap', 'XSStrike', 'JSluice'], strength: 'strong' },
                    { source: 'Hydra', targets: ['CrackMapExec', 'Impacket'], strength: 'medium' },
                    { source: 'Wireshark', targets: ['Ettercap', 'Bettercap', 'Network Analysis'], strength: 'weak' },
                  ].map((connection, idx) => (
                    <div key={idx} className="flex items-center gap-3 p-2 rounded-lg bg-accent/30">
                      <div className="px-2 py-1 bg-primary/20 rounded text-xs font-medium min-w-[80px] text-center">
                        {connection.source}
                      </div>
                      <div className="flex-1 flex items-center gap-1">
                        <div className={`h-0.5 flex-1 rounded ${
                          connection.strength === 'strong' ? 'bg-green-500' :
                          connection.strength === 'medium' ? 'bg-yellow-500' : 'bg-gray-500'
                        }`} />
                        <ArrowRight className="h-3 w-3 text-muted-foreground" />
                      </div>
                      <div className="flex flex-wrap gap-1 justify-end">
                        {connection.targets.map((target) => (
                          <span key={target} className="px-2 py-0.5 bg-secondary rounded text-xs">
                            {target}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Layers className="h-4 w-4" />
                  Category Correlations
                </CardTitle>
                <CardDescription>How different security domains interact</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {[
                    { from: 'Reconnaissance', to: 'Web Security', correlation: 95, desc: 'Discovery feeds web testing' },
                    { from: 'Network Security', to: 'Malware Analysis', correlation: 78, desc: 'PCAP analysis for malware' },
                    { from: 'OSINT', to: 'Social Engineering', correlation: 88, desc: 'Target profiling' },
                    { from: 'Cloud Security', to: 'Container Security', correlation: 92, desc: 'Containerized cloud apps' },
                    { from: 'IoT Security', to: 'Physical Security', correlation: 65, desc: 'Device access vectors' },
                    { from: 'Mobile Security', to: 'Forensics', correlation: 72, desc: 'Mobile device forensics' },
                  ].map((corr, idx) => (
                    <div key={idx} className="space-y-1">
                      <div className="flex items-center justify-between text-sm">
                        <span>{corr.from}</span>
                        <ArrowRight className="h-3 w-3 text-muted-foreground mx-2" />
                        <span>{corr.to}</span>
                        <span className="font-medium ml-auto">{corr.correlation}%</span>
                      </div>
                      <Progress value={corr.correlation} className="h-1.5" />
                      <p className="text-xs text-muted-foreground">{corr.desc}</p>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Attack Kill Chain Visualization */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                <Skull className="h-4 w-4" />
                Attack Kill Chain Coverage
              </CardTitle>
              <CardDescription>Tool coverage across cyber kill chain phases</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="overflow-x-auto">
                <div className="flex gap-2 min-w-max pb-2">
                  {[
                    { phase: 'Reconnaissance', tools: ['NMAP', 'Amass', 'TheHarvester', 'Shodan'], coverage: 92 },
                    { phase: 'Weaponization', tools: ['Metasploit', 'Veil'], coverage: 68 },
                    { phase: 'Delivery', tools: ['Gophish', 'SET', 'King Phisher'], coverage: 85 },
                    { phase: 'Exploitation', tools: ['Metasploit', 'SQLMap', 'Commix'], coverage: 95 },
                    { phase: 'Installation', tools: ['Cuckoo', 'ANY.RUN', 'Joe Sandbox'], coverage: 78 },
                    { phase: 'C2', tools: ['Wireshark', 'Zeek', 'Suricata'], coverage: 88 },
                    { phase: 'Actions', tools: ['Volatility', 'Autopsy', 'Sleuth Kit'], coverage: 82 },
                  ].map((phase, idx) => (
                    <div key={idx} className="flex flex-col items-center p-3 rounded-lg border bg-card min-w-[140px]">
                      <span className="text-xs font-medium mb-2 text-center">{phase.phase}</span>
                      <div className={`w-full h-2 rounded-full mb-2 ${
                        phase.coverage >= 90 ? 'bg-green-500' :
                        phase.coverage >= 75 ? 'bg-yellow-500' : 'bg-red-500'
                      }`} style={{ width: `${phase.coverage}%` }} />
                      <span className="text-xs text-muted-foreground mb-2">{phase.coverage}%</span>
                      <div className="flex flex-wrap gap-1 justify-center">
                        {phase.tools.map((tool) => (
                          <Badge key={tool} variant="outline" className="text-[10px] px-1 py-0">
                            {tool}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Threat Intelligence Tab */}
        <TabsContent value="threats" className="space-y-6">
          {/* Threat Summary Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <Card className="border-red-500/30 bg-red-500/5">
              <CardContent className="p-4 pt-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-red-500/20 rounded-lg">
                    <Skull className="h-5 w-5 text-red-500" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-red-500">{mockThreats.filter(t => t.severity === 'critical').length}</p>
                    <p className="text-xs text-muted-foreground">Critical Threats</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card className="border-orange-500/30 bg-orange-500/5">
              <CardContent className="p-4 pt-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-orange-500/20 rounded-lg">
                    <AlertTriangle className="h-5 w-5 text-orange-500" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-orange-500">{mockThreats.filter(t => t.severity === 'high').length}</p>
                    <p className="text-xs text-muted-foreground">High Priority</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card className="border-blue-500/30 bg-blue-500/5">
              <CardContent className="p-4 pt-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-blue-500/20 rounded-lg">
                    <Globe className="h-5 w-5 text-blue-500" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-blue-500">{mockThreats.filter(t => t.source === 'osint').length}</p>
                    <p className="text-xs text-muted-foreground">OSINT Feeds</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card className="border-purple-500/30 bg-purple-500/5">
              <CardContent className="p-4 pt-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-purple-500/20 rounded-lg">
                    <Bitcoin className="h-5 w-5 text-purple-500" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-purple-500">{mockThreats.filter(t => t.source === 'crypto').length}</p>
                    <p className="text-xs text-muted-foreground">Crypto IOCs</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Emerging Threats Ticker */}
          <Card className="overflow-hidden">
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                <Radio className="h-4 w-4 text-red-500 animate-pulse" />
                Emerging Threats Live Feed
              </CardTitle>
            </CardHeader>
            <CardContent className="p-0">
              <div className="overflow-hidden">
                <div className="flex gap-4 animate-marquee whitespace-nowrap py-3 px-4">
                  {[...mockThreats, ...mockThreats].map((threat, idx) => (
                    <div key={`${threat.id}-${idx}`} className="inline-flex items-center gap-2 px-4 py-2 rounded-full bg-accent/50 border shrink-0">
                      <SeverityBadge severity={threat.severity} />
                      <span className="text-sm font-medium">{threat.title}</span>
                      <span className="text-xs text-muted-foreground">• {threat.source.toUpperCase()}</span>
                    </div>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Threat Intelligence List */}
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-base flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4" />
                  Aggregated Threat Intelligence
                </CardTitle>
                <div className="flex items-center gap-2">
                  <Badge variant="outline">{mockThreats.length} Total IOCs</Badge>
                  <Button variant="outline" size="sm" className="gap-1">
                    <RefreshCw className="h-3 w-3" /> Refresh
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[400px]">
                <div className="space-y-3">
                  {mockThreats.map((threat) => (
                    <div key={threat.id} className="p-4 rounded-lg border bg-card hover:bg-accent/30 transition-colors">
                      <div className="flex items-start justify-between gap-4">
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-2 mb-1">
                            <SeverityBadge severity={threat.severity} />
                            <Badge variant="outline" className="text-[10px]">
                              {threat.source.toUpperCase()}
                            </Badge>
                          </div>
                          <h4 className="font-medium text-sm mb-1">{threat.title}</h4>
                          {threat.description && (
                            <p className="text-xs text-muted-foreground mb-2">{threat.description}</p>
                          )}
                          <div className="flex items-center gap-3 text-xs">
                            <span className="flex items-center gap-1 text-muted-foreground">
                              <Tag className="h-3 w-3" />
                              <code className="px-1.5 py-0.5 bg-muted rounded font-mono text-[10px]">
                                {threat.iocValue.length > 30 ? threat.iocValue.substring(0, 30) + '...' : threat.iocValue}
                              </code>
                            </span>
                            <span className="text-muted-foreground">IOC Type: {threat.iocType.toUpperCase()}</span>
                          </div>
                        </div>
                        <div className="flex items-center gap-1 shrink-0">
                          <Button variant="ghost" size="icon" className="h-8 w-8">
                            <ExternalLink className="h-3 w-3" />
                          </Button>
                          <Button variant="ghost" size="icon" className="h-8 w-8">
                            <Bookmark className="h-3 w-3" />
                          </Button>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>

          {/* IOC Summary */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Server className="h-4 w-4" />
                  Malicious IPs
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-2">
                  {mockThreats.filter(t => t.iocType === 'ip').slice(0, 4).map((t) => (
                    <div key={t.id} className="flex items-center justify-between p-2 rounded bg-destructive/5 text-sm">
                      <code className="font-mono text-xs">{t.iocValue}</code>
                      <SeverityBadge severity={t.severity} />
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Globe className="h-4 w-4" />
                  Suspicious Domains
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-2">
                  {mockThreats.filter(t => t.iocType === 'domain').slice(0, 4).map((t) => (
                    <div key={t.id} className="flex items-center justify-between p-2 rounded bg-destructive/5 text-sm">
                      <code className="font-mono text-xs">{t.iocValue}</code>
                      <SeverityBadge severity={t.severity} />
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Hash className="h-4 w-4" />
                  File Hashes
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-2">
                  {mockThreats.filter(t => t.iocType === 'hash').slice(0, 4).map((t) => (
                    <div key={t.id} className="flex items-center justify-between p-2 rounded bg-destructive/5 text-sm">
                      <code className="font-mono text-xs">{t.iocValue.substring(0, 16)}...</code>
                      <SeverityBadge severity={t.severity} />
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Activity Tab */}
        <TabsContent value="activity" className="space-y-6">
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-base flex items-center gap-2">
                  <Activity className="h-4 w-4" />
                  Live Activity Feed
                </CardTitle>
                <div className="flex items-center gap-2">
                  <Badge variant="outline" className="gap-1">
                    <span className="w-2 h-2 rounded-full bg-green-500 animate-pulse" />
                    Live
                  </Badge>
                  <Select defaultValue="all">
                    <SelectTrigger className="w-[130px] h-8 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Activities</SelectItem>
                      <SelectItem value="scan">Scans</SelectItem>
                      <SelectItem value="finding">Findings</SelectItem>
                      <SelectItem value="alert">Alerts</SelectItem>
                      <SelectItem value="action">Actions</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <CardDescription>Real-time events from all security tools</CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[500px] pr-4">
                <div className="space-y-3">
                  {activities.map((activity) => (
                    <ActivityCard key={activity.id} activity={activity} />
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Reports Tab */}
        <TabsContent value="reports" className="space-y-6">
          {/* Quick Generate */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                <FileText className="h-4 w-4" />
                Quick Report Generation
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <Button variant="outline" className="h-auto py-4 flex-col gap-2">
                  <ShieldAlert className="h-6 w-6 text-red-500" />
                  <span>Vulnerability Report</span>
                </Button>
                <Button variant="outline" className="h-auto py-4 flex-col gap-2">
                  <ShieldCheck className="h-6 w-6 text-green-500" />
                  <span>Compliance Report</span>
                </Button>
                <Button variant="outline" className="h-auto py-4 flex-col gap-2">
                  <Target className="h-6 w-6 text-blue-500" />
                  <span>Pentest Report</span>
                </Button>
                <Button variant="outline" className="h-auto py-4 flex-col gap-2">
                  <BarChart3 className="h-6 w-6 text-purple-500" />
                  <span>Executive Summary</span>
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* Recent Reports */}
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-base flex items-center gap-2">
                  <FolderOpen className="h-4 w-4" />
                  Recent Reports
                </CardTitle>
                <Button variant="outline" size="sm" className="gap-1">
                  <FolderOpen className="h-3 w-3" /> View All
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {mockReports.map((report) => (
                  <div key={report.id} className="flex items-center justify-between p-4 rounded-lg border bg-card hover:bg-accent/30 transition-colors">
                    <div className="flex items-start gap-4">
                      <div className={`p-2 rounded-lg ${
                        report.type === 'vulnerability' ? 'bg-red-500/20' :
                        report.type === 'compliance' ? 'bg-green-500/20' :
                        report.type === 'pentest' ? 'bg-blue-500/20' : 'bg-purple-500/20'
                      }`}>
                        {report.type === 'vulnerability' ? <ShieldAlert className="h-5 w-5 text-red-500" /> :
                         report.type === 'compliance' ? <ShieldCheck className="h-5 w-5 text-green-500" /> :
                         report.type === 'pentest' ? <Target className="h-5 w-5 text-blue-500" /> :
                         <BarChart3 className="h-5 w-5 text-purple-500" />}
                      </div>
                      <div>
                        <h4 className="font-medium text-sm">{report.title}</h4>
                        <div className="flex items-center gap-2 mt-1 text-xs text-muted-foreground">
                          <Calendar className="h-3 w-3" />
                          <span>{report.date.toLocaleDateString()}</span>
                          {report.size && <span>• {report.size}</span>}
                          <span>• {report.tools.length} tools</span>
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge variant={
                        report.status === 'completed' ? 'default' :
                        report.status === 'generating' ? 'secondary' : 'outline'
                      }>
                        {report.status === 'completed' && <CheckCircle2 className="h-3 w-3 mr-1" />}
                        {report.status === 'generating' && <RefreshCw className="h-3 w-3 mr-1 animate-spin" />}
                        {report.status === 'scheduled' && <Clock className="h-3 w-3 mr-1" />}
                        {report.status.charAt(0).toUpperCase() + report.status.slice(1)}
                      </Badge>
                      {report.status === 'completed' && (
                        <Button variant="ghost" size="icon" className="h-8 w-8">
                          <Download className="h-4 w-4" />
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          {/* Scheduled Reports */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                <CalendarClock className="h-4 w-4" />
                Scheduled Reports
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {[
                  { name: 'Weekly Vulnerability Scan', schedule: 'Every Monday 06:00', next: 'In 2 days', status: 'active' },
                  { name: 'Monthly Compliance Audit', schedule: '1st of each month', next: 'In 12 days', status: 'active' },
                  { name: 'Executive Dashboard', schedule: 'Daily 08:00', next: 'Tomorrow', status: 'active' },
                  { name: 'Quarterly Risk Assessment', schedule: 'Quarter start', next: 'In 45 days', status: 'paused' },
                ].map((scheduled, idx) => (
                  <div key={idx} className="flex items-center justify-between p-3 rounded-lg border">
                    <div className="flex items-center gap-3">
                      <div className={`w-2 h-2 rounded-full ${scheduled.status === 'active' ? 'bg-green-500' : 'bg-gray-400'}`} />
                      <div>
                        <p className="text-sm font-medium">{scheduled.name}</p>
                        <p className="text-xs text-muted-foreground">{scheduled.schedule}</p>
                      </div>
                    </div>
                    <div className="text-right">
                      <p className="text-xs text-muted-foreground">{scheduled.next}</p>
                      <Button variant="ghost" size="sm" className="h-6 text-xs">Configure</Button>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Unified Search Tab */}
        <TabsContent value="search" className="space-y-6">
          <Card>
            <CardContent className="p-6">
              <div className="max-w-2xl mx-auto space-y-4">
                <div className="relative">
                  <Search className="absolute left-4 top-1/2 transform -translate-y-1/2 h-5 w-5 text-muted-foreground" />
                  <Input
                    placeholder="Search across all tools, findings, reports, and threat intelligence..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-12 h-12 text-lg"
                  />
                </div>
                <div className="flex flex-wrap gap-2 justify-center">
                  {['Critical Vulnerabilities', 'Running Scans', 'Recent Alerts', 'Reports', 'IP Addresses', 'Domains'].map((filter) => (
                    <Button key={filter} variant="outline" size="sm" className="rounded-full">
                      {filter}
                    </Button>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Search Results Preview */}
          {(searchQuery.length > 0 || true) && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <Card className="lg:col-span-2">
                <CardHeader className="pb-3">
                  <CardTitle className="text-base flex items-center gap-2">
                    <Search className="h-4 w-4" />
                    Quick Actions
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {[
                      { icon: ScanLine, label: 'Start New Scan', desc: 'Launch a comprehensive security scan' },
                      { icon: FileText, label: 'Generate Report', desc: 'Create a custom security report' },
                      { icon: ShieldAlert, label: 'Review Findings', desc: 'Analyze recent vulnerability findings' },
                      { icon: Users, label: 'Manage Team', desc: 'View team members and permissions' },
                      { icon: Settings, label: 'Configuration', desc: 'Adjust platform settings' },
                      { icon: Download, label: 'Export Data', desc: 'Download scan results and reports' },
                    ].map((action, idx) => (
                      <Button key={idx} variant="outline" className="h-auto p-4 flex-col items-start gap-2">
                        <action.icon className="h-5 w-5 text-primary" />
                        <div className="text-left">
                          <p className="font-medium text-sm">{action.label}</p>
                          <p className="text-xs text-muted-foreground">{action.desc}</p>
                        </div>
                      </Button>
                    ))}
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-base flex items-center gap-2">
                    <Clock className="h-4 w-4" />
                    Recent Searches
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-2">
                    {['SQL Injection vulnerabilities', '192.168.1.0/24 scan results', 'PCI-DSS compliance report', 'CVE-2024-1234', 'admin panel discovery'].map((query, idx) => (
                      <button key={idx} className="w-full flex items-center gap-2 p-2 rounded-md hover:bg-accent/50 text-left text-sm">
                        <Clock className="h-3 w-3 text-muted-foreground" />
                        <span className="truncate">{query}</span>
                      </button>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Sub-components
function ToolCard({ tool, isFavorite = false }: { tool: ToolStatus; isFavorite?: boolean }) {
  const IconComponent = tool.icon;
  
  return (
    <div className="group relative p-3 rounded-lg border bg-card hover:bg-accent/50 hover:border-primary/50 transition-all cursor-pointer">
      {isFavorite && (
        <Star className="absolute top-2 right-2 h-3.5 w-3.5 text-yellow-500 fill-yellow-500" />
      )}
      <div className="flex items-center gap-3">
        <div className={`p-2 rounded-lg ${
          tool.status === 'running' ? 'bg-blue-500/20' :
          tool.status === 'online' ? 'bg-green-500/20' :
          tool.status === 'error' ? 'bg-red-500/20' : 'bg-gray-500/20'
        }`}>
          <IconComponent className={`h-4 w-4 ${
            tool.status === 'running' ? 'text-blue-500' :
            tool.status === 'online' ? 'text-green-500' :
            tool.status === 'error' ? 'text-red-500' : 'text-gray-500'
          }`} />
        </div>
        <div className="min-w-0 flex-1">
          <p className="text-sm font-medium truncate group-hover:text-primary transition-colors">{tool.name}</p>
          <StatusIndicator status={tool.status} />
        </div>
      </div>
      {tool.findings !== undefined && (
        <div className="mt-2 text-xs text-muted-foreground">
          {tool.findings} findings
        </div>
      )}
    </div>
  );
}

function ActivityCard({ activity }: { activity: ActivityItem }) {
  const icons: Record<string, React.ComponentType<{ className?: string }>> = {
    scan: ScanLine,
    finding: AlertTriangle,
    alert: AlertOctagon,
    action: CheckCircle2,
  };
  
  const IconComponent = icons[activity.type] || Activity;
  
  const borderColor = {
    critical: 'border-l-red-500',
    high: 'border-l-orange-500',
    medium: 'border-l-yellow-500',
    low: 'border-l-green-500',
    info: 'border-l-blue-500',
  };

  return (
    <div className={`flex items-start gap-3 p-3 rounded-r-lg border-l-4 bg-card/50 ${borderColor[activity.severity]}`}>
      <div className={`p-1.5 rounded-lg shrink-0 ${
        activity.type === 'scan' ? 'bg-blue-500/20' :
        activity.type === 'finding' ? 'bg-orange-500/20' :
        activity.type === 'alert' ? 'bg-red-500/20' : 'bg-green-500/20'
      }`}>
        <IconComponent className={`h-4 w-4 ${
          activity.type === 'scan' ? 'text-blue-500' :
          activity.type === 'finding' ? 'text-orange-500' :
          activity.type === 'alert' ? 'text-red-500' : 'text-green-500'
        }`} />
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2 mb-0.5">
          <SeverityBadge severity={activity.severity} />
          <span className="text-[10px] uppercase text-muted-foreground font-medium">{activity.type}</span>
        </div>
        <p className="text-sm font-medium">{activity.message}</p>
        {activity.details && (
          <p className="text-xs text-muted-foreground mt-0.5">{activity.details}</p>
        )}
        <div className="flex items-center gap-2 mt-1.5 text-xs text-muted-foreground">
          <span className="flex items-center gap-1">
            <Zap className="h-3 w-3" />
            {activity.tool}
          </span>
          <span>•</span>
          <span>{formatTimeAgo(activity.timestamp)}</span>
        </div>
      </div>
    </div>
  );
}

function formatTimeAgo(date: Date): string {
  const seconds = Math.floor((Date.now() - date.getTime()) / 1000);
  
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

// Additional Lucide Icons that might be missing
function WordPress(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="currentColor">
      <path d="M21.469 6.825c.84 1.537 1.318 3.3 1.318 5.175 0 3.979-2.156 7.456-5.363 9.325l3.295-9.527c.615-1.54.82-2.771.82-3.864 0-.405-.026-.78-.07-1.11m-7.981.105c.647-.03 1.232-.105 1.232-.105.582-.075.514-.93-.067-.899 0 0-1.755.135-2.88.135-1.064 0-2.85-.15-2.85-.15-.585-.03-.655.855-.075.885 0 0 .54.061 1.125.09l1.68 4.605-2.37 7.08L5.354 6.9c.647-.03 1.232-.1 1.232-.1.585-.068.516-.93-.065-.896 0 0-1.746.138-2.87.138-.2 0-.438-.008-.69-.015C4.06 3.66 7.068 2.04 10.5 2.04c2.622 0 4.99.996 6.777 2.64-.043-.003-.085-.008-.13-.008-1.065 0-1.82.93-1.82 1.926 0 .895.514 1.65 1.064 2.547.41.72.89 1.645.89 2.99 0 .915-.354 1.98-.82 3.45l-1.075 3.585-3.9-11.61.001.015zM10.5 22.96c-1.317 0-2.574-.276-3.714-.77l3.94-11.45 4.04 11.072c.028.065.06.124.094.18-1.375.618-2.9.966-4.52.966M1.212 12c0-2.549.87-4.89 2.326-6.751l6.39 17.51C5.59 21.628 2.212 17.188 2.212 12M10.5 0C4.701 0 0 4.701 0 10.5S4.701 21 10.5 21 21 16.299 21 10.5 16.299 0 10.5 0z"/>
    </svg>
  );
}

function Linux(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="currentColor">
      <path d="M12.504 0c-.155 0-.315.008-.48.021-4.226.333-3.105 4.807-3.17 6.298-.076 1.092-.3 1.953-1.05 3.02-.885 1.051-2.127 2.75-2.716 4.521-.278.832-.41 1.684-.287 2.489a.424.424 0 10.834-.159c-.108-.707.005-1.431.249-2.172.543-1.635 1.67-3.224 2.544-4.26.888-1.051 1.433-2.042 1.523-3.37.053-.811.03-1.86.281-2.773.243-.884.71-1.647 1.644-1.872.099-.023.564-.096 1.065-.051.553.05 1.027.237 1.027.237s.255.093.206.38c-.05.288-.306.17-.306.17s-.69-.256-1.445-.162c-.73.091-1.17.571-1.37 1.235-.197.66-.146 1.47-.08 2.116.078.764.51 1.519 1.018 2.143.653.804 1.503 1.612 2.166 2.643.678 1.053 1.145 2.311 1.222 3.635.077 1.323-.245 2.635-1.03 3.684a.424.424 0 00.684.5c.91-1.228 1.285-2.74 1.198-4.225-.088-1.485-.62-2.877-1.365-4.04-.696-1.087-1.59-1.94-2.273-2.782-.49-.607-.86-1.214-.922-1.81-.053-.516-.028-1.175.112-1.745.137-.558.425-.97.936-1.106.217-.058.527-.053.812.007.285.06.543.173.543.173s.3.126.393-.147c.093-.273-.118-.41-.118-.41s-.305-.178-.678-.274a3.129 3.129 0 00-.835-.103z"/>
    </svg>
  );
}

function Android(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="currentColor">
      <path d="M17.523 15.3414c-.5511 0-.9993-.4486-.9993-.9997s.4482-.9993.9993-.9993c.5511 0 .9993.4482.9993.9993 0 .5511-.4482.9997-.9993.9997m-11.046 0c-.5511 0-.9993-.4486-.9993-.9997s.4482-.9993.9993-.9993c.5511 0 .9993.4482.9993.9993 0 .5511-.4482.9997-.9993.9997m11.4045-6.02l1.9973-3.4594a.416.416 0 00-.1521-.5676.4161.4161 0 00-.5676.1521l-2.0223 3.503C15.5902 8.2439 13.8533 7.850 12 7.850s-3.5902.3939-5.1368 1.0995L4.841 5.4465a.4161.4161 0 00-.5676-.1521.416.416 0 00-.1521.5676l1.9973 3.4594C2.6889 11.1867.3432 14.6599.3432 18.6602h23.3136c0-4.0003-2.3458-7.4735-5.7753-9.3388M24 20.3331H0v1.2491c0 .6903.5598 1.2501 1.2501 1.2501h21.4998c.6903 0 1.2501-.5598 1.2501-1.2501v-1.2491z"/>
    </svg>
  );
}

function Bird(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M16 7h.01M3.4 18H12a8 8 0 0 0 8-8V7a4 4 0 0 0-7.28-2.3L2 20" />
      <path d="m20 7 2 .5-2 .5" />
      <path d="M10 18v3" />
      <path d="M14 17.75V21" />
      <path d="M7 18a6 6 0 0 0 3.84-10.61" />
    </svg>
  );
}

function Bee(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="currentColor">
      <path d="M12 2C9.243 2 7 4.243 7 7v3H6c-1.103 0-2 .897-2 2v8c0 1.103.897 2 2 2h12c1.103 0 2-.897 2-2v-8c0-1.103-.897-2-2-2h-1V7c0-2.757-2.243-5-5-5zm0 2c1.654 0 3 1.346 3 3v3H9V7c0-1.654 1.346-3 3-3zm-6 8h12v8H6v-8z"/>
    </svg>
  );
}

function Fish(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M6.5 12c.94-3.46 3.93-6 7.5-6s6.56 2.54 7.5 6c-.94 3.46-3.93 6-7.5 6s-6.56-2.54-7.5-6z" />
      <path d="M2 12h2" />
      <path d="M22 12h-2" />
      <path d="M12 2v2" />
      <path d="M12 20v2" />
    </svg>
  );
}

function Spider(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="3" />
      <path d="M12 1v4M12 19v4M4.22 4.22l2.83 2.83M16.95 16.95l2.83 2.83M1 12h4M19 12h4M4.22 19.78l2.83-2.83M16.95 7.05l2.83-2.83" />
    </svg>
  );
}

function Ticket(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M2 9a3 3 0 0 1 0 6v2a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-2a3 3 0 0 1 0-6V7a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2Z" />
      <path d="M13 5v2" />
      <path d="M13 17v2" />
      <path d="M13 11v2" />
    </svg>
  );
}

function KeyRound(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="7.5" cy="15.5" r="5.5" />
      <path d="m21 2-9.6 9.6" />
      <path d="m15.5 7.5 3 3L22 7l-3-3" />
    </svg>
  );
}

function CheckSquare(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  );
}

function Scale(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="m16 16 3-8 3 8c-.87.65-1.92 1-3 1s-2.13-.35-3-1z" />
      <path d="m2 16 3-8 3 8c-.87.65-1.92 1-3 1s-2.13-.35-3-1z" />
      <path d="M7 21h10" />
      <path d="M12 3v18" />
      <path d="M3 7h2c2 0 5-1 7-2 2 1 5 2 7 2h2" />
    </svg>
  );
}

function FileDown(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <polyline points="7 10 12 15 17 10" />
      <line x1="12" y1="15" x2="12" y2="3" />
    </svg>
  );
}

function LayoutDashboard(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="3" width="7" height="9" />
      <rect x="14" y="3" width="7" height="5" />
      <rect x="14" y="12" width="7" height="9" />
      <rect x="3" y="16" width="7" height="5" />
    </svg>
  );
}

function Frame(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <line x1="22" y1="12" x2="2" y2="12" />
      <path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z" />
    </svg>
  );
}

function Footprints(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M4 16v-2.38C4 11.5 2.97 10.5 3 8c.03-2.72 1.49-6 4.5-6C9.37 2 10 3.8 10 5.5c0 3.11-2 5.66-2 8.68V16a2 2 0 1 1-4 0Z" />
      <path d="M20 20v-2.38c0-2.12 1.03-3.12 1-5.62-.03-2.72-1.49-6-4.5-6C14.63 6 14 7.8 14 9.5c0 3.11 2 5.66 2 8.68V20a2 2 0 1 0 4 0Z" />
      <path d="M16 17h4" />
      <path d="M4 13h4" />
    </svg>
  );
}

function MagnifyingGlass(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="11" cy="11" r="8" />
      <path d="m21 21-4.3-4.3" />
    </svg>
  );
}

function CalendarClock(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="4" width="18" height="18" rx="2" ry="2" />
      <line x1="16" y1="2" x2="16" y2="6" />
      <line x1="8" y1="2" x2="8" y2="6" />
      <line x1="3" y1="10" x2="21" y2="10" />
      <circle cx="12" cy="16" r="3" />
      <path d="M12 14v2l1 1" />
    </svg>
  );
}

function Skull(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 5c-4.4 0-8 3.6-8 8 0 2.2.9 4.2 2.4 5.6L6 21h12l-.4-2.4C19.1 17.2 20 15.2 20 13c0-4.4-3.6-8-8-8z" />
      <circle cx="9" cy="12" r="1.5" />
      <circle cx="15" cy="12" r="1.5" />
      <path d="M10 16h4" />
    </svg>
  );
}

function Tag(props: { className?: string }) {
  return (
    <svg {...props} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12.586 2.586A2 2 0 0 0 11.172 2H4a2 2 0 0 0-2 2v7.172a2 2 0 0 0 .586 1.414l8.704 8.704a2.2 2.2 0 0 0 3.112 0l4.704-4.704a2.2 2.2 0 0 0 0-3.112L12.586 2.586z" />
      <circle cx="7.5" cy="7.5" r="1.5" fill="currentColor" />
    </svg>
  );
}
