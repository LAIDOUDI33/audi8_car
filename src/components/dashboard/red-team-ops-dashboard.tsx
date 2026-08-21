'use client';

import React, { useState, useEffect } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Crosshair,
  Target,
  Sword,
  Shield,
  Zap,
  Radio,
  Globe,
  Lock,
  Key,
  Terminal,
  Eye,
  FileText,
  Calendar,
  Users,
  Settings,
  Play,
  Pause,
  AlertTriangle,
  CheckCircle,
  Clock,
  XCircle,
  ChevronRight,
  Search,
  Plus,
  Send,
  Download,
  RefreshCw,
  Activity,
  Bug,
  UserCheck,
  FileSearch,
  Network,
  Mail,
  BarChart3,
  Layers,
  Cpu,
  Database,
  Wifi,
  ShieldAlert,
  ShieldCheck,
  AlertCircle,
  Info,
  TrendingUp,
  TrendingDown,
  Minus,
  ArrowUpRight,
  ArrowDownRight,
  MoreHorizontal,
  Filter,
  Copy,
  ExternalLink,
  Hash,
  Globe2,
  LockKeyhole,
  Fingerprint,
  Radar,
  Rocket,
  Skull,
  Ghost,
  EyeOff,
  UserX,
  PackageOpen,
  ClipboardList,
  Wrench,
  HardDrive,
  Cloud,
  Server,
  Monitor,
  Smartphone,
  Code,
  FileCode,
  Webhook,
  Braces,
  TerminalSquare,
  KeyRound,
  UserPlus,
  Building2,
  MapPin,
  CalendarDays,
  Clock4,
  Timer,
  Gauge,
  TargetIcon,
  Crosshairs,
  Swords,
  Flame,
  Bomb,
  Explosion,
  RadioTower,
  Signal,
  Broadcast,
  Megaphone,
  MailWarning,
  MailOpen,
  MousePointerClick,
  Link2,
  Unlink,
  ShieldHalf,
  SwordIcon,
  Knife,
  Axe,
  Hammer,
  Drill,
  Pickaxe,
  Wrench as WrenchIcon,
  Screwdriver,
  Cog,
  Gear,
  Settings2,
  SlidersHorizontal,
  ListChecks,
  CheckSquare,
  Square,
  CircleDot,
  Dot,
  Pointer,
  MousePointer,
  HandMetal,
  ScanLine,
  ScanFace,
  ScanBarcode,
  ScanText,
  QrCode,
  Barcode,
  Fingerprint as FingerprintIcon,
  Footprints,
  ShoePrints,
  Route,
  Navigation,
  Compass,
  MapPinned,
  Pin,
  Flag,
  FlagTriangleLeft,
  FlagOff,
  Bookmark,
  BookmarkCheck,
  Tag,
  Tags,
  Stamp,
  Award,
  Trophy,
  Medal,
  Star,
  StarHalf,
  Sparkles,
  ZapOff,
  Bolt,
  Flashlight,
  Lightbulb,
  Bulb,
  Sun,
  Moon,
  Sunrise,
  Sunset,
  CloudRain,
  CloudSnow,
  CloudLightning,
  Thunder,
  Snowflake,
  Wind,
  Droplets,
  Waves,
  FlameKindling,
  FireExtinguisher,
  Burn,
  Sparkle,
  Gem,
  Diamond,
  Ruby,
  Emerald,
  Leaf,
  Flower,
  Flower2,
  TreePine,
  Mountain,
  MountainSnow,
  Volcano,
  Castle,
  Tent,
  Umbrella,
  Home,
  Building,
  Store,
  Warehouse,
  Factory,
  OfficeBuilding,
  Landmark,
  Banknote,
  Coins,
  Wallet,
  CreditCard,
  Receipt,
  Ticket,
  TicketCheck,
  TicketX,
  Percent,
  Calculator,
  Scale,
  Balance,
  Gavel,
  Scale3d,
  ClipboardCheck,
  ClipboardList as ClipboardListIcon,
  ClipboardX,
  ClipboardType,
  FileSignature,
  PenTool,
  Pencil,
  Edit3,
  Type,
  AlignLeft,
  AlignCenter,
  AlignRight,
  Justify,
  Bold,
  Italic,
  Underline,
  Strikethrough,
  Highlighter,
  Eraser,
  Paintbrush,
  Palette,
  SwatchBook,
  Brush,
  FillDrip,
  PaintBucket,
  BorderAll,
  BorderBottom,
  BorderLeft,
  BorderRight,
  borderTop,
  BorderNone,
  CircleDot as CircleDotIcon,
  Circle,
  Square as SquareIcon,
  Triangle,
  Hexagon,
  Octagon,
  Pentagon,
  Star as StarIcon,
  Heart,
  HeartHandshake,
  ThumbsUp,
  ThumbsDown,
  MessageSquare,
  MessageCircle,
  Send as SendIcon,
  Reply,
  ReplyAll,
  Forward,
  Share,
  Share2,
  Inbox,
  InboxIcon,
  Archive,
  Package,
  PackageCheck,
  PackageX,
  Truck,
  ShoppingCart,
  Cart,
  Basket,
  Bag,
  Luggage,
  Briefcase,
  Backpack,
  School,
  GraduationCap,
  BookOpen,
  BookMarked,
  BookCopy,
  Library,
  BookHeart,
  BookUp,
  BookDown,
  BookLocked,
  BookKey,
  BookOpenCheck,
  AudioLines,
  Volume2,
  Volume,
  Volume1,
  VolumeX,
  Mic,
  MicOff,
  Video,
  VideoOff,
  Camera,
  CameraOff,
  Image,
  ImageIcon,
  Film,
  Clapperboard,
  Tv,
  MonitorIcon,
  SmartphoneIcon,
  Tablet,
  Laptop,
  Headphones,
  Speaker,
  Headset,
  Gamepad2,
  Controller,
  Joystick,
  Piano,
  Guitar,
  Music,
  Music2,
  Music3,
  Music4,
  Disc3,
  Vinyl,
  RadioIcon,
  Tuner,
  Airplay,
  Cast,
  Chromecast,
  Projector,
  Presentation,
  LayoutDashboard,
  LayoutGrid,
  LayoutList,
  LayoutTemplate,
  Layout,
  PanelLeft,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRight,
  PanelRightClose,
  PanelRightOpen,
  PanelTop,
  PanelBottom,
  PanelBottomClose,
  PanelBottomOpen,
  Sidebar,
  SidebarOpen,
  SidebarClose,
  Menu,
  AppWindow,
  Window,
  Maximize2,
  Minimize2,
  X,
  PlusCircle,
  MinusCircle,
  ZoomIn,
  ZoomOut,
  Expand,
  Shrink,
  Fullscreen,
  Minimize,
  RotateCw,
  RotateCcw,
  FlipHorizontal2,
  FlipVertical2,
  Crop,
  Scissors,
  Move,
  MoveHorizontal,
  MoveVertical,
  MoveDiagonal,
  MoveDiagonal2,
  ArrowUp,
  ArrowDown,
  ArrowLeft,
  ArrowRight,
  ArrowsPointingUp,
  ArrowsPointingDown,
  ArrowsPointingLeft,
  ArrowsPointingRight,
  UpDown,
  LeftRight,
  ChevronsUpDown,
  ChevronsLeftRight,
  ChevronUp,
  ChevronDown,
  ChevronLeft,
  ChevronsUp,
  ChevronsDown,
  ChevronsLeft,
  ChevronsRight,
  ArrowUpLeft,
  ArrowUpRight,
  ArrowDownLeft,
  ArrowDownRight,
  ArrowLeftRight,
  ArrowUpDown,
  CornerDownLeft,
  CornerDownRight,
  CornerUpLeft,
  CornerUpRight,
  DoubleArrowLeft,
  DoubleArrowRight,
  DoubleArrowUp,
  DoubleArrowDown,
  CircleChevronLeft,
  CircleChevronRight,
  CircleChevronUp,
  CircleChevronDown,
  SkipBack,
  SkipForward,
  Rewind,
  FastForward,
  PlayPause,
  Repeat,
  Repeat1,
  Shuffle,
  GripVertical,
  GripHorizontal,
  Grip,
  DotsVertical,
  DotsHorizontal,
  CircleDotBig,
  CircleEllipsis,
  Ellipsis,
  EllipsisVertical,
  MoreVertical,
  Combine,
  Unfold,
  Fold,
  Pipette,
  Wand,
  WandSparkles,
  MagicWand,
  Sparkles as SparklesIcon,
  Confetti,
  PartyPopper,
  Gift,
  Cake,
  Candy,
  Cherry,
  Grape,
  Apple,
  Banana,
  Lemon,
  Citrus,
  Carrot,
  Corn,
  Pepper,
  Tomatoes,
  Pizza,
  Hamburger,
  Croissant,
  Cookie,
  IceCreamCone,
  IceCreamBowl,
  CandyCane,
  Lollipop,
  Milk,
  Coffee,
  Tea,
  CupSoda,
  ClapperboardIcon,
  FilmIcon,
  TvIcon,
  MonitorSpeaker,
  Webcam,
  WebcamIcon,
  ScreenShare,
  ScreenShareOff,
  CastIcon,
  PictureInPicture,
  PictureInPicture2,
  Subtitles,
  Captions,
  CaptionsOff,
  Languages,
  Accessibility,
  Ear,
  EarOff,
  HearingAid,
  Brain,
  Pulse,
  HeartPulse,
  Bone,
  Dna,
  TestTubes,
  FlaskConical,
  Pill,
  Syringe,
  Stethoscope,
  AccessIcon,
  Wheelchair,
  Baby,
  Dog,
  Cat,
  Bird,
  Fish,
  BugIcon,
  Worm,
  Spider,
  Ladybug,
  LeafIcon,
  TreeDeciduous,
  TreePineIcon,
  Mushroom,
  Cactus,
  FlowerLotus,
  Shell,
  Snail,
  Rabbit,
  Turtle,
  OctagonIcon,
  HexagonIcon,
  TriangleAlert,
  CircleAlert,
  Triangle,
  CircleSlash,
  Ban,
  StopCircle,
  AlertOctagon,
  AlertTriangleIcon,
  Loader2,
  Loader,
  RotateCwIcon,
  RefreshCcw,
  RefreshCwIcon,
  Undo,
  Redo,
  History,
  ClockIcon,
  Clock1,
  Clock2,
  Clock3,
  Clock4,
  Clock5,
  Clock6,
  Clock7,
  Clock8,
  Clock9,
  Clock10,
  Clock11,
  Clock12,
  AlarmClock,
  AlarmClockOff,
  Watch,
  TimerIcon,
  TimerReset,
  Stopwatch,
  TimerSand,
  Hourglass,
  CalendarIcon,
  CalendarDaysIcon,
  CalendarRange,
  CalendarMinus,
  CalendarPlus,
  CalendarCheck,
  CalendarX,
  CalendarClock,
  CalendarOff,
  CalendarHeart,
  CalendarSearch,
  CalendarFold,
  CalendarCog,
  DaysLeft,
  DateRange,
  DateTime,
  Time,
  Timezone,
  MapIcon,
  MapPinIcon,
  PinIcon,
  PinOffIcon,
  NavigationIcon,
  CompassIcon,
  RouteIcon,
  FootprintsIcon,
  ShoePrintIcon,
  Forklift,
  TruckIcon,
  Car,
  Ambulance,
  Taxi,
  Bike,
  Bus,
  TrainFront,
  TrainTrack,
  ShipWheel,
  Anchor,
  Sailboat,
  PlaneTakeoff,
  PlaneLanding,
  Plane,
  RocketIcon,
  Space,
  Orbit,
  Satellite,
  Telescope,
  Binoculars,
  Glasses,
  Contact,
  IdCard,
  Passport,
  ScanFaceIcon,
  ScanLineIcon,
  FingerprintIcon as FingerprintIcon2,
  ScanBarcodeIcon,
  QrCodeIcon,
  BarcodeIcon,
  ScanTextIcon,
  ScanIcon,
  SearchIcon,
  Bell,
  BellRing,
  BellOff,
  Notification,
  NotificationIcon,
  Ring,
  AlarmSmoke,
  Siren,
  MegaphoneIcon,
  VolumeIcon,
  Bluetooth,
  Usb,
  Hdmi,
  Cable,
  Plug,
  PlugZap,
  PlugZap2,
  Unplug,
  ZapIcon,
  Battery,
  BatteryCharging,
  BatteryFull,
  BatteryMedium,
  BatteryLow,
  BatteryWarning,
  Charge,
  Power,
  PowerOff,
  ToggleLeft,
  ToggleRight,
  SwitchCamera,
  CameraSwitch,
  FlipHorizontal,
  FlipVertical,
  RoundArrowLeft,
  RoundArrowRight,
  RoundArrowDown,
  RoundArrowUp,
  Return,
  Enter,
  Backspace,
  Delete,
  Keyboard,
  Mouse,
  MousePointer2,
  MousePointerClickIcon,
  PointerIcon,
  PointerBan,
  Hand,
  Palm,
  Salute,
  EyeIcon,
  EyeOffIcon,
  View,
  Invisible,
  ScanEye,
  Scan,
  ScanSearch,
  ScanHeart,
  ScanBarcode as ScanBarcodeIcon2,
  ScanQrCode,
  ScanFace as ScanFaceIcon2,
  ScanLine as ScanLineIcon2,
  ScanText as ScanTextIcon2,
  ScanUser,
  ScanBarcode as ScanBarcodeIcon3,
  ScanQrCode as ScanQrCodeIcon2,
  ScanFace as ScanFaceIcon3,
  ScanLine as ScanLineIcon3,
  ScanText as ScanTextIcon3,
  Scan as ScanIcon2,
  ScanSearch as ScanSearchIcon,
  ScanHeart as ScanHeartIcon,
  ScanEye as ScanEyeIcon,
  ScanUser as ScanUserIcon,
  ScanBarcode as ScanBarcodeIcon4,
  ScanQrCode as ScanQrCodeIcon3,
  ScanFace as ScanFaceIcon4,
  ScanLine as ScanLineIcon4,
  ScanText as ScanTextIcon4,
  Scan as ScanIcon3,
  ScanSearch as ScanSearchIcon2,
  ScanHeart as ScanHeartIcon2,
  ScanEye as ScanEyeIcon2,
  ScanUser as ScanUserIcon2,
} from 'lucide-react';

// Types
interface Operation {
  id: string;
  name: string;
  codeName: string;
  client: string;
  type: string;
  status: string;
  priority: string;
  startDate: string;
  endDate: string;
  objectives: Objective[];
  teamMembers: TeamMember[];
  metrics: OperationMetrics;
  killChainProgress: KillChainPhase[];
}

interface Objective {
  id: string;
  name: string;
  description: string;
  priority: string;
  status: string;
  category: string;
  mitreTechnique?: string;
}

interface TeamMember {
  id: string;
  name: string;
  role: string;
  specializations: string[];
  status: string;
  certifications: string[];
}

interface OperationMetrics {
  objectivesCompleted: number;
  objectivesTotal: number;
  hostsCompromised: number;
  credentialsObtained: number;
  dataExfiltrated: string;
  detectionRate: number;
  timeToFirstObjective: string;
  techniquesUsed: string[];
  totalHours: number;
  successRate: number;
}

interface KillChainPhase {
  phase: string;
  status: string;
  progress: number;
  findings: number;
}

interface Finding {
  id: string;
  operationId: string;
  title: string;
  severity: string;
  category: string;
  description: string;
  impact: string;
  remediation: string;
  cvssScore?: number;
  mitreTactics: string[];
  mitreTechniques: string[];
  status: string;
  discoveredAt: string;
  discoveredBy: string;
  host?: string;
  cve?: string;
}

interface Tool {
  id: string;
  name: string;
  category: string;
  version: string;
  description: string;
  capabilities: string[];
  mitreTechniques: string[];
  status: string;
  license: string;
}

interface PhishingCampaign {
  id: string;
  operationId: string;
  name: string;
  template: string;
  targetList: TargetGroup[];
  scheduledSend: string;
  status: string;
  results?: PhishingResults;
}

interface TargetGroup {
  department: string;
  count: number;
  riskLevel: string;
}

interface PhishingResults {
  sent: number;
  delivered: number;
  opened: number;
  clicked: number;
  submitted: number;
  reported: number;
  openRate: number;
  clickRate: number;
  submitRate: number;
  reportRate: number;
}

const PORT = 3192;

// Helper functions
function getStatusColor(status: string): string {
  const colors: Record<string, string> = {
    active: 'bg-green-500',
    completed: 'bg-blue-500',
    planning: 'bg-yellow-500',
    paused: 'bg-orange-500',
    aborted: 'bg-red-500',
    draft: 'bg-gray-500',
    scheduled: 'bg-purple-500',
    sending: 'bg-indigo-500',
    cancelled: 'bg-red-400',
    available: 'bg-green-500',
    in_use: 'bg-yellow-500',
    maintenance: 'bg-orange-500',
    deprecated: 'bg-gray-500',
    busy: 'bg-red-500',
    off_duty: 'bg-gray-400',
    available_member: 'bg-green-500'
  };
  return colors[status] || 'bg-gray-500';
}

function getStatusBadgeVariant(status: string): 'default' | 'secondary' | 'destructive' | 'outline' {
  if (status === 'active' || status === 'completed' || status === 'available') return 'default';
  if (status === 'aborted' || status === 'cancelled') return 'destructive';
  return 'outline';
}

function getSeverityColor(severity: string): string {
  const colors: Record<string, string> = {
    critical: 'text-red-600 bg-red-50 border-red-200',
    high: 'text-orange-600 bg-orange-50 border-orange-200',
    medium: 'text-yellow-600 bg-yellow-50 border-yellow-200',
    low: 'text-blue-600 bg-blue-50 border-blue-200',
    info: 'text-gray-600 bg-gray-50 border-gray-200'
  };
  return colors[severity] || colors.info;
}

function getSeverityIcon(severity: string) {
  switch (severity) {
    case 'critical': return <ShieldAlert className="h-4 w-4 text-red-600" />;
    case 'high': return <AlertTriangle className="h-4 w-4 text-orange-600" />;
    case 'medium': return <AlertCircle className="h-4 w-4 text-yellow-600" />;
    case 'low': return <Info className="h-4 w-4 text-blue-600" />;
    default: return <Info className="h-4 w-4 text-gray-600" />;
  }
}

export function RedTeamOpsDashboard() {
  const [operations, setOperations] = useState<Operation[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [tools, setTools] = useState<Tool[]>([]);
  const [teamMembers, setTeamMembers] = useState<TeamMember[]>([]);
  const [phishingCampaigns, setPhishingCampaigns] = useState<PhishingCampaign[]>([]);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('command-center');
  const [selectedOperation, setSelectedOperation] = useState<Operation | null>(null);

  // Fetch data on mount
  useEffect(() => {
    fetchInitialData();
  }, []);

  async function fetchInitialData() {
    try {
      const [opsRes, toolsRes, teamRes, phishRes] = await Promise.all([
        fetch(`/api/red-team-ops?XTransformPort=${PORT}/api/operations`),
        fetch(`/api/red-team-ops?XTransformPort=${PORT}/api/tools/arsenal`),
        fetch(`/api/red-team-ops?XTransformPort=${PORT}/api/team/members`),
        fetch(`/api/red-team-ops?XTransformPort=${PORT}/api/mock-phishing`)
      ]);

      const opsData = await opsRes.json();
      const toolsData = await toolsRes.json();
      const teamData = await teamRes.json();
      const phishData = await phishRes.json();

      if (opsData.success) {
        setOperations(opsData.operations);
        if (opsData.operations.length > 0) {
          setSelectedOperation(opsData.operations[0]);
        }
      }

      if (toolsData.success) {
        setTools(toolsData.tools);
      }

      if (teamData.success) {
        setTeamMembers(teamData.members);
      }

      if (phishData.success) {
        setPhishingCampaigns(phishData.campaigns);
      }

      // Fetch findings
      const findRes = await fetch(`/api/red-team-ops?XTransformPort=${PORT}/api/report/findings`);
      const findData = await findRes.json();
      if (findData.success) {
        setFindings(findData.findings);
      }
    } catch (error) {
      console.error('Error fetching data:', error);
    } finally {
      setLoading(false);
    }
  }

  // API call helper
  async function apiCall(endpoint: string, options?: RequestInit) {
    try {
      const res = await fetch(`/api/red-team-ops?XTransformPort=${PORT}${endpoint}`, {
        headers: { 'Content-Type': 'application/json', ...options?.headers },
        ...options
      });
      return await res.json();
    } catch (error) {
      console.error('API call error:', error);
      return { error: error instanceof Error ? error.message : 'Unknown error' };
    }
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="flex flex-col items-center gap-4">
          <Loader2 className="h-8 w-8 animate-spin text-primary" />
          <p className="text-muted-foreground">Loading Red Team Operations Center...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <div className="p-3 rounded-lg bg-gradient-to-br from-red-500 to-orange-600">
            <Crosshair className="h-8 w-8 text-white" />
          </div>
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Red Team Operations Center</h1>
            <p className="text-muted-foreground">Comprehensive attack simulation and adversary emulation platform</p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <Button variant="outline" onClick={fetchInitialData}>
            <RefreshCw className="mr-2 h-4 w-4" />
            Refresh
          </Button>
          <Dialog>
            <DialogTrigger asChild>
              <Button>
                <Plus className="mr-2 h-4 w-4" />
                New Operation
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-2xl">
              <DialogHeader>
                <DialogTitle>Create New Operation</DialogTitle>
                <DialogDescription>
                  Set up a new red team engagement or adversary simulation exercise.
                </DialogDescription>
              </DialogHeader>
              <CreateOperationForm onSubmit={async (data) => {
                await apiCall('/api/operations/create', {
                  method: 'POST',
                  body: JSON.stringify(data)
                });
                fetchInitialData();
              }} />
            </DialogContent>
          </Dialog>
        </div>
      </div>

      {/* Stats Overview */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-4">
        <StatCard
          title="Active Operations"
          value={operations.filter(o => o.status === 'active').length.toString()}
          icon={<Activity className="h-5 w-5 text-green-600" />}
          trend="+12%"
          trendUp={true}
        />
        <StatCard
          title="Total Findings"
          value={findings.length.toString()}
          icon={<Bug className="h-5 w-5 text-red-600" />}
          trend="+5"
          trendUp={true}
        />
        <StatCard
          title="Critical/High"
          value={`${findings.filter(f => f.severity === 'critical').length}/${findings.filter(f => f.severity === 'high').length}`}
          icon={<AlertTriangle className="h-5 w-5 text-orange-600" />}
          trend="-2"
          trendUp={false}
        />
        <StatCard
          title="Hosts Compromised"
          value={operations.reduce((sum, o) => sum + o.metrics.hostsCompromised, 0).toString()}
          icon={<Server className="h-5 w-5 text-purple-600" />}
          trend="+8"
          trendUp={true}
        />
        <StatCard
          title="Avg Detection Rate"
          value={`${Math.round(operations.reduce((sum, o) => sum + o.metrics.detectionRate, 0) / Math.max(operations.length, 1))}%`}
          icon={<Eye className="h-5 w-5 text-blue-600" />}
          trend="-5%"
          trendUp={false}
        />
      </div>

      {/* Main Content Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid grid-cols-7 lg:w-auto lg:flex-wrap">
          <TabsTrigger value="command-center" className="gap-2">
            <Crosshair className="h-4 w-4" />
            <span className="hidden sm:inline">Command Center</span>
          </TabsTrigger>
          <TabsTrigger value="planner" className="gap-2">
            <Target className="h-4 w-4" />
            <span className="hidden sm:inline">Planner</span>
          </TabsTrigger>
          <TabsTrigger value="killchain" className="gap-2">
            <Zap className="h-4 w-4" />
            <span className="hidden sm:inline">Kill Chain</span>
          </TabsTrigger>
          <TabsTrigger value="mitre" className="gap-2">
            <Layers className="h-4 w-4" />
            <span className="hidden sm:inline">MITRE ATT&CK</span>
          </TabsTrigger>
          <TabsTrigger value="arsenal" className="gap-2">
            <PackageOpen className="h-4 w-4" />
            <span className="hidden sm:inline">Arsenal</span>
          </TabsTrigger>
          <TabsTrigger value="phishing" className="gap-2">
            <MailWarning className="h-4 w-4" />
            <span className="hidden sm:inline">Phishing</span>
          </TabsTrigger>
          <TabsTrigger value="findings" className="gap-2">
            <FileSearch className="h-4 w-4" />
            <span className="hidden sm:inline">Findings</span>
          </TabsTrigger>
        </TabsList>

        {/* Tab Content */}
        <TabsContent value="command-center" className="space-y-6 mt-6">
          <OperationsCommandCenter
            operations={operations}
            selectedOperation={selectedOperation}
            onSelectOperation={setSelectedOperation}
            onAction={async (opId, action) => {
              await apiCall(`/api/operations/${opId}/${action}`, { method: 'POST' });
              fetchInitialData();
            }}
          />
        </TabsContent>

        <TabsContent value="planner" className="space-y-6 mt-6">
          <OperationPlanner operations={operations} onCreate={async (data) => {
            await apiCall('/api/operations/create', { method: 'POST', body: JSON.stringify(data) });
            fetchInitialData();
          }} />
        </TabsContent>

        <TabsContent value="killchain" className="space-y-6 mt-6">
          <KillChainView operation={selectedOperation} />
        </TabsContent>

        <TabsContent value="mitre" className="space-y-6 mt-6">
          <MitreNavigator />
        </TabsContent>

        <TabsContent value="arsenal" className="space-y-6 mt-6">
          <ArsenalManager tools={tools} />
        </TabsContent>

        <TabsContent value="phishing" className="space-y-6 mt-6">
          <PhishingManager campaigns={phishingCampaigns} onLaunch={async (data) => {
            await apiCall('/api/mock-phishing', { method: 'POST', body: JSON.stringify(data) });
            fetchInitialData();
          }} />
        </TabsContent>

        <TabsContent value="findings" className="space-y-6 mt-6">
          <FindingsTracker findings={findings} operations={operations} />
        </TabsContent>

        <TabsContent value="reports" className="space-y-6 mt-6">
          <ReportGenerator operations={operations} findings={findings} />
        </TabsContent>

        <TabsContent value="roe" className="space-y-6 mt-6">
          <RulesOfEngagement />
        </TabsContent>

        <TabsContent value="team" className="space-y-6 mt-6">
          <TeamManagement members={teamMembers} />
        </TabsContent>

        <TabsContent value="intel" className="space-y-6 mt-6">
          <IntelligenceHub />
        </TabsContent>

        <TabsContent value="calendar" className="space-y-6 mt-6">
          <CalendarView />
        </TabsContent>
      </Tabs>

      {/* Secondary Tabs */}
      <div className="mt-6">
        <Tabs defaultValue="reports">
          <TabsList className="mb-4">
            <TabsTrigger value="reports" className="gap-2"><FileText className="h-4 w-4" /> Reports</TabsTrigger>
            <TabsTrigger value="roe" className="gap-2"><Shield className="h-4 w-4" /> ROE</TabsTrigger>
            <TabsTrigger value="team" className="gap-2"><Users className="h-4 w-4" /> Team</TabsTrigger>
            <TabsTrigger value="intel" className="gap-2"><Globe className="h-4 w-4" /> Intel</TabsTrigger>
            <TabsTrigger value="calendar" className="gap-2"><Calendar className="h-4 w-4" /> Calendar</TabsTrigger>
            <TabsTrigger value="execute" className="gap-2"><Terminal className="h-4 w-4" /> Execute</TabsTrigger>
          </TabsList>

          <TabsContent value="reports">
            <ReportGenerator operations={operations} findings={findings} />
          </TabsContent>

          <TabsContent value="roe">
            <RulesOfEngagement />
          </TabsContent>

          <TabsContent value="team">
            <TeamManagement members={teamMembers} />
          </TabsContent>

          <TabsContent value="intel">
            <IntelligenceHub />
          </TabsContent>

          <TabsContent value="calendar">
            <CalendarView />
          </TabsContent>

          <TabsContent value="execute">
            <ExecutionPanel onExecute={async (type, data) => {
              const result = await apiCall(`/api/execute/${type}`, {
                method: 'POST',
                body: JSON.stringify(data)
              });
              return result;
            }} />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}

// Stat Card Component
function StatCard({ title, value, icon, trend, trendUp }: {
  title: string; value: string; icon: React.ReactNode; trend: string; trendUp: boolean;
}) {
  return (
    <Card>
      <CardContent className="p-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-muted">{icon}</div>
            <div>
              <p className="text-sm text-muted-foreground">{title}</p>
              <p className="text-2xl font-bold">{value}</p>
            </div>
          </div>
          <div className={`flex items-center gap-1 text-sm ${trendUp ? 'text-green-600' : 'text-red-600'}`}>
            {trendUp ? <TrendingUp className="h-4 w-4" /> : <TrendingDown className="h-4 w-4" />}
            {trend}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// Operations Command Center Component
function OperationsCommandCenter({
  operations,
  selectedOperation,
  onSelectOperation,
  onAction
}: {
  operations: Operation[];
  selectedOperation: Operation | null;
  onSelectOperation: (op: Operation) => void;
  onAction: (opId: string, action: string) => void;
}) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Operations List */}
      <Card className="lg:col-span-1">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Radio className="h-5 w-5" />
            Active Operations
          </CardTitle>
          <CardDescription>{operations.length} total engagements</CardDescription>
        </CardHeader>
        <CardContent>
          <ScrollArea className="h-[500px]">
            <div className="space-y-3">
              {operations.map(op => (
                <div
                  key={op.id}
                  className={`p-4 rounded-lg border cursor-pointer transition-all hover:shadow-md ${
                    selectedOperation?.id === op.id ? 'border-primary bg-primary/5' : 'hover:border-primary/50'
                  }`}
                  onClick={() => onSelectOperation(op)}
                >
                  <div className="flex items-start justify-between mb-2">
                    <div>
                      <h4 className="font-semibold">{op.name}</h4>
                      <p className="text-sm text-muted-foreground font-mono">{op.codeName}</p>
                    </div>
                    <Badge variant={getStatusBadgeVariant(op.status)} className="capitalize">
                      {op.status.replace('_', ' ')}
                    </Badge>
                  </div>
                  <div className="flex items-center gap-2 text-sm text-muted-foreground mb-2">
                    <Building2 className="h-3 w-3" />
                    {op.client}
                  </div>
                  <Progress value={(op.metrics.objectivesCompleted / Math.max(op.metrics.objectivesTotal, 1)) * 100} className="h-2" />
                  <div className="flex justify-between mt-1 text-xs text-muted-foreground">
                    <span>{op.metrics.objectivesCompleted}/{op.metrics.objectivesTotal} objectives</span>
                    <span>{op.metrics.detectionRate}% detected</span>
                  </div>
                </div>
              ))}
            </div>
          </ScrollArea>
        </CardContent>
      </Card>

      {/* Operation Detail */}
      <Card className="lg:col-span-2">
        <CardHeader>
          {selectedOperation ? (
            <>
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2">
                  <Target className="h-5 w-5" />
                  {selectedOperation.name}
                </CardTitle>
                <div className="flex gap-2">
                  {selectedOperation.status === 'planning' && (
                    <Button size="sm" onClick={() => onAction(selectedOperation.id, 'start')}>
                      <Play className="mr-1 h-3 w-3" /> Start
                    </Button>
                  )}
                  {selectedOperation.status === 'active' && (
                    <Button size="sm" variant="outline" onClick={() => onAction(selectedOperation.id, 'pause')}>
                      <Pause className="mr-1 h-3 w-3" /> Pause
                    </Button>
                  )}
                  {(selectedOperation.status === 'active' || selectedOperation.status === 'paused') && (
                    <Button size="sm" variant="default" onClick={() => onAction(selectedOperation.id, 'complete')}>
                      <CheckCircle className="mr-1 h-3 w-3" /> Complete
                    </Button>
                  )}
                </div>
              </div>
              <CardDescription>{selectedOperation.client} • {selectedOperation.type.replace('_', ' ')}</CardDescription>
            </>
          ) : (
            <>
              <CardTitle>Select an Operation</CardTitle>
              <CardDescription>Choose an operation from the list to view details</CardDescription>
            </>
          )}
        </CardHeader>
        <CardContent>
          {selectedOperation ? (
            <div className="space-y-6">
              {/* Metrics Grid */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <MetricBox label="Hosts Compromised" value={selectedOperation.metrics.hostsCompromised.toString()} icon={<Server className="h-4 w-4" />} />
                <MetricBox label="Credentials" value={selectedOperation.metrics.credentialsObtained.toString()} icon={<Key className="h-4 w-4" />} />
                <MetricBox label="Data Exfiltrated" value={selectedOperation.metrics.dataExfiltrated} icon={<HardDrive className="h-4 w-4" />} />
                <MetricBox label="Success Rate" value={`${selectedOperation.metrics.successRate}%`} icon={<TrendingUp className="h-4 w-4" />} />
              </div>

              {/* Objectives */}
              <div>
                <h4 className="font-semibold mb-3 flex items-center gap-2">
                  <ListChecks className="h-4 w-4" /> Objectives
                </h4>
                <div className="space-y-2">
                  {selectedOperation.objectives.map(obj => (
                    <div key={obj.id} className="flex items-center gap-3 p-3 rounded-lg bg-muted/50">
                      <div className={`p-1.5 rounded-full ${getStatusColor(obj.status)}`} />
                      <div className="flex-1">
                        <div className="flex items-center gap-2">
                          <span className="font-medium">{obj.name}</span>
                          <Badge variant="outline" className="text-xs capitalize">{obj.priority}</Badge>
                        </div>
                        <p className="text-sm text-muted-foreground">{obj.description}</p>
                      </div>
                      <Badge variant={obj.status === 'completed' ? 'default' : 'outline'} className="capitalize text-xs">
                        {obj.status.replace('_', ' ')}
                      </Badge>
                    </div>
                  ))}
                </div>
              </div>

              {/* Team */}
              <div>
                <h4 className="font-semibold mb-3 flex items-center gap-2">
                  <Users className="h-4 w-4" /> Team Members
                </h4>
                <div className="flex flex-wrap gap-2">
                  {selectedOperation.teamMembers.map(member => (
                    <div key={member.id} className="flex items-center gap-2 px-3 py-2 rounded-lg border bg-card">
                      <div className={`w-2 h-2 rounded-full ${getStatusColor(member.status)}`} />
                      <span className="font-medium text-sm">{member.name}</span>
                      <Badge variant="secondary" className="text-xs capitalize">{member.role}</Badge>
                    </div>
                  ))}
                </div>
              </div>

              {/* Timeline Preview */}
              <div>
                <h4 className="font-semibold mb-3 flex items-center gap-2">
                  <Clock className="h-4 w-4" /> Recent Activity
                </h4>
                <div className="space-y-2 max-h-[200px] overflow-y-auto">
                  {selectedOperation.timeline.slice(-5).reverse().map(event => (
                    <div key={event.id} className="flex items-start gap-3 text-sm">
                      <div className={`mt-1.5 w-2 h-2 rounded-full ${
                        event.type === 'finding' ? 'bg-red-500' :
                        event.type === 'milestone' ? 'bg-blue-500' :
                        event.type === 'action' ? 'bg-green-500' : 'bg-gray-500'
                      }`} />
                      <div>
                        <p className="font-medium">{event.title}</p>
                        <p className="text-xs text-muted-foreground">{new Date(event.timestamp).toLocaleString()}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="flex items-center justify-center h-[300px] text-muted-foreground">
              <div className="text-center">
                <Crosshair className="h-12 w-12 mx-auto mb-3 opacity-20" />
                <p>Select an operation to view details</p>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// Metric Box Component
function MetricBox({ label, value, icon }: { label: string; value: string; icon: React.ReactNode }) {
  return (
    <div className="p-3 rounded-lg border bg-card">
      <div className="flex items-center gap-2 text-muted-foreground mb-1">
        {icon}
        <span className="text-xs">{label}</span>
      </div>
      <p className="text-xl font-bold">{value}</p>
    </div>
  );
}

// Create Operation Form
function CreateOperationForm({ onSubmit }: { onSubmit: (data: any) => void }) {
  const [formData, setFormData] = useState({
    name: '',
    codeName: '',
    client: '',
    type: 'red_team',
    priority: 'high',
    startDate: new Date().toISOString().split('T')[0],
    notes: ''
  });

  return (
    <form onSubmit={(e) => {
      e.preventDefault();
      onSubmit(formData);
    }} className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <div className="space-y-2">
          <Label htmlFor="name">Operation Name *</Label>
          <Input
            id="name"
            placeholder="e.g., Operation Crimson Storm"
            value={formData.name}
            onChange={(e) => setFormData({ ...formData, name: e.target.value })}
            required
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="codeName">Code Name</Label>
          <Input
            id="codeName"
            placeholder="e.g., CRIMSON-STORM"
            value={formData.codeName}
            onChange={(e) => setFormData({ ...formData, codeName: e.target.value.toUpperCase() })}
          />
        </div>
      </div>
      <div className="grid grid-cols-2 gap-4">
        <div className="space-y-2">
          <Label htmlFor="client">Client *</Label>
          <Input
            id="client"
            placeholder="e.g., Acme Corporation"
            value={formData.client}
            onChange={(e) => setFormData({ ...formData, client: e.target.value })}
            required
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="type">Engagement Type</Label>
          <Select value={formData.type} onValueChange={(v) => setFormData({ ...formData, type: v })}>
            <SelectTrigger><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="red_team">Red Team</SelectItem>
              <SelectItem value="purple_team">Purple Team</SelectItem>
              <SelectItem value="adversary_simulation">Adversary Simulation</SelectItem>
              <SelectItem value="bug_bounty">Bug Bounty Support</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
      <div className="grid grid-cols-2 gap-4">
        <div className="space-y-2">
          <Label htmlFor="priority">Priority</Label>
          <Select value={formData.priority} onValueChange={(v) => setFormData({ ...formData, priority: v })}>
            <SelectTrigger><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="critical">Critical</SelectItem>
              <SelectItem value="high">High</SelectItem>
              <SelectItem value="medium">Medium</SelectItem>
              <SelectItem value="low">Low</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="space-y-2">
          <Label htmlFor="startDate">Start Date</Label>
          <Input
            id="startDate"
            type="date"
            value={formData.startDate}
            onChange={(e) => setFormData({ ...formData, startDate: e.target.value })}
          />
        </div>
      </div>
      <div className="space-y-2">
        <Label htmlFor="notes">Notes</Label>
        <Textarea
          id="notes"
          placeholder="Additional notes about this operation..."
          value={formData.notes}
          onChange={(e) => setFormData({ ...formData, notes: e.target.value })}
          rows={3}
        />
      </div>
      <div className="flex justify-end gap-3">
        <Button type="submit">
          <Plus className="mr-2 h-4 w-4" />
          Create Operation
        </Button>
      </div>
    </form>
  );
}

// Operation Planner Component
function OperationPlanner({ operations, onCreate }: { operations: Operation[]; onCreate: (data: any) => void }) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Target className="h-5 w-5" />
            New Operation Template
          </CardTitle>
        </CardHeader>
        <CardContent>
          <CreateOperationForm onSubmit={onCreate} />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ClipboardList className="h-5 w-5" />
            Operation Templates
          </CardTitle>
          <CardDescription>Quick-start templates for common engagement types</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {[
              { name: 'Full Red Team Assessment', desc: 'Comprehensive red team engagement with all attack phases', icon: <Sword className="h-5 w-5" />, type: 'red_team' },
              { name: 'Purple Team Exercise', desc: 'Collaborative detection and response testing with blue team', icon: <Shield className="h-5 w-5" />, type: 'purple_team' },
              { name: 'Adversary Emulation', desc: 'Emulate specific threat actor TTPs and procedures', icon: <Ghost className="h-5 w-5" />, type: 'adversary_simulation' },
              { name: 'Phishing Campaign', desc: 'Focused social engineering and phishing assessment', icon: <MailWarning className="h-5 w-5" />, type: 'red_team' },
              { name: 'Cloud Assessment', desc: 'Cloud infrastructure and IAM security testing', icon: <Cloud className="h-5 w-5" />, type: 'adversary_simulation' },
              { name: 'Active Directory Assessment', desc: 'Deep-dive AD security and lateral movement testing', icon: <Network className="h-5 w-5" />, type: 'red_team' }
            ].map((template, i) => (
              <div key={i} className="flex items-start gap-3 p-3 rounded-lg border hover:bg-accent cursor-pointer transition-colors">
                <div className="p-2 rounded-lg bg-primary/10 text-primary">{template.icon}</div>
                <div className="flex-1">
                  <h4 className="font-medium">{template.name}</h4>
                  <p className="text-sm text-muted-foreground">{template.desc}</p>
                </div>
                <Button size="sm" variant="ghost" onClick={() => onCreate({
                  name: template.name,
                  codeName: template.name.toUpperCase().replace(/\s/g, '-'),
                  client: '',
                  type: template.type,
                  priority: 'high',
                  startDate: new Date().toISOString().split('T')[0]
                })}>
                  Use
                </Button>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

// Kill Chain View Component
function KillChainView({ operation }: { operation: Operation | null }) {
  const phases = [
    { name: 'Reconnaissance', icon: <Eye className="h-5 w-5" />, color: '#6366f1' },
    { name: 'Weaponization', icon: <Sword className="h-5 w-5" />, color: '#8b5cf6' },
    { name: 'Delivery', icon: <Send className="h-5 w-5" />, color: '#a855f7' },
    { name: 'Exploitation', icon: <Zap className="h-5 w-5" />, color: '#d946ef' },
    { name: 'Installation', icon: <Download className="h-5 w-5" />, color: '#ec4899' },
    { name: 'Command & Control', icon: <Radio className="h-5 w-5" />, color: '#f43f5e' },
    { name: 'Actions', icon: <Target className="h-5 w-5" />, color: '#ef4444' }
  ];

  const progress = operation?.killChainProgress || phases.map(p => ({
    phase: p.name,
    status: 'not_started',
    progress: 0,
    findings: 0
  }));

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Zap className="h-5 w-5" />
          Cyber Kill Chain Progress
        </CardTitle>
        <CardDescription>
          Lockheed Martin Cyber Kill Chain visualization for {operation?.name || 'selected operation'}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="relative">
          {/* Connection Line */}
          <div className="absolute top-10 left-0 right-0 h-1 bg-gradient-to-r from-indigo-500 via-pink-500 to-red-500 -z-10" />

          <div className="grid grid-cols-7 gap-4">
            {phases.map((phase, i) => {
              const phaseProgress = progress[i];
              const statusColors: Record<string, string> = {
                completed: 'bg-green-500',
                in_progress: 'bg-yellow-500 animate-pulse',
                not_started: 'bg-gray-300',
                skipped: 'bg-gray-400'
              };

              return (
                <div key={phase.name} className="flex flex-col items-center">
                  <div className={`w-16 h-16 rounded-full flex items-center justify-center text-white shadow-lg ${statusColors[phaseProgress?.status || 'not_started']}`}>
                    {phase.icon}
                  </div>
                  <p className="text-xs font-medium text-center mt-2">{phase.name}</p>
                  <p className="text-xs text-muted-foreground">{phaseProgress?.progress || 0}%</p>
                  {phaseProgress?.findings > 0 && (
                    <Badge variant="destructive" className="mt-1 text-xs">
                      {phaseProgress.findings} findings
                    </Badge>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* Phase Details */}
        <Separator className="my-6" />
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
          {phases.map((phase, i) => {
            const phaseProgress = progress[i];
            return (
              <div key={phase.name} className="p-4 rounded-lg border">
                <div className="flex items-center gap-2 mb-2">
                  <div style={{ color }}>{phase.icon}</div>
                  <h4 className="font-semibold">{phase.name}</h4>
                </div>
                <div className="space-y-2">
                  <div className="flex justify-between text-sm">
                    <span>Status:</span>
                    <Badge variant="outline" className="capitalize">{phaseProgress?.status?.replace('_', ' ')}</Badge>
                  </div>
                  <Progress value={phaseProgress?.progress || 0} className="h-2" />
                  <div className="flex justify-between text-xs text-muted-foreground">
                    <span>Progress</span>
                    <span>{phaseProgress?.progress || 0}%</span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </CardContent>
    </Card>
  );
}

// MITRE Navigator Component
function MitreNavigator() {
  const [selectedTactic, setSelectedTactic] = useState<string>('TA0001');
  const [techniques, setTechniques] = useState<any[]>([]);

  const tactics = [
    { id: 'TA0001', name: 'Initial Access', icon: <DoorOpen className="h-4 w-4" /> },
    { id: 'TA0002', name: 'Execution', icon: <Play className="h-4 w-4" /> },
    { id: 'TA0003', name: 'Persistence', icon: <Anchor className="h-4 w-4" /> },
    { id: 'TA0004', name: 'Privilege Escalation', icon: <ArrowUp className="h-4 w-4" /> },
    { id: 'TA0005', name: 'Defense Evasion', icon: <EyeOff className="h-4 w-4" /> },
    { id: 'TA0006', name: 'Credential Access', icon: <Key className="h-4 w-4" /> },
    { id: 'TA0007', name: 'Discovery', icon: <Search className="h-4 w-4" /> },
    { id: 'TA0008', name: 'Lateral Movement', icon: <MoveRight className="h-4 w-4" /> },
    { id: 'TA0009', name: 'Collection', icon: <FolderOpen className="h-4 w-4" /> },
    { id: 'TA0010', name: 'Exfiltration', icon: <Upload className="h-4 w-4" /> },
    { id: 'TA0011', name: 'Command & Control', icon: <Radio className="h-4 w-4" /> },
    { id: 'TA0040', name: 'Impact', icon: <Bomb className="h-4 w-4" /> },
    { id: 'TA0042', name: 'Resource Development', icon: <Hammer className="h-4 w-4" /> }
  ];

  useEffect(() => {
    fetch(`/api/red-team-ops?XTransformPort=${PORT}/api/techniques?tactic=${selectedTactic}`)
      .then(res => res.json())
      .then(data => {
        if (data.success) setTechniques(data.techniques);
      });
  }, [selectedTactic]);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
      {/* Tactics Sidebar */}
      <Card className="lg:col-span-1">
        <CardHeader>
          <CardTitle className="text-base">MITRE Tactics</CardTitle>
        </CardHeader>
        <CardContent>
          <ScrollArea className="h-[500px]">
            <div className="space-y-1">
              {tactics.map(tactic => (
                <button
                  key={tactic.id}
                  className={`w-full flex items-center gap-3 p-3 rounded-lg text-left transition-colors ${
                    selectedTactic === tactic.id ? 'bg-primary text-primary-foreground' : 'hover:bg-accent'
                  }`}
                  onClick={() => setSelectedTactic(tactic.id)}
                >
                  {tactic.icon}
                  <div>
                    <p className="font-medium text-sm">{tactic.name}</p>
                    <p className="text-xs opacity-70">{tactic.id}</p>
                  </div>
                </button>
              ))}
            </div>
          </ScrollArea>
        </CardContent>
      </Card>

      {/* Techniques Panel */}
      <Card className="lg:col-span-3">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Layers className="h-5 w-5" />
            Techniques - {tactics.find(t => t.id === selectedTactic)?.name}
          </CardTitle>
          <CardDescription>{techniques.length} techniques in this tactic</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>ID</TableHead>
                  <TableHead>Technique Name</TableHead>
                  <TableHead>Description</TableHead>
                  <TableHead>Difficulty</TableHead>
                  <TableHead>Detection</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {techniques.map(tech => (
                  <TableRow key={tech.id}>
                    <TableCell className="font-mono font-medium">{tech.id}</TableCell>
                    <TableCell className="font-medium">{tech.name}</TableCell>
                    <TableCell className="max-w-xs truncate">{tech.description}</TableCell>
                    <TableCell>
                      <Badge variant={
                        tech.difficulty === 'easy' ? 'secondary' :
                        tech.difficulty === 'medium' ? 'outline' : 'destructive'
                      }>
                        {tech.difficulty}
                      </Badge>
                    </TableCell>
                    <TableCell className="max-w-xs truncate text-sm text-muted-foreground">
                      {tech.detection}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

// Arsenal Manager Component
function ArsenalManager({ tools }: { tools: Tool[] }) {
  const [filter, setFilter] = useState('all');
  
  const categories = ['all', ...new Set(tools.map(t => t.category))];
  const filteredTools = filter === 'all' ? tools : tools.filter(t => t.category === filter);

  return (
    <div className="space-y-6">
      {/* Category Filters */}
      <div className="flex flex-wrap gap-2">
        {categories.map(cat => (
          <Button
            key={cat}
            variant={filter === cat ? 'default' : 'outline'}
            size="sm"
            onClick={() => setFilter(cat)}
          >
            {cat === 'all' ? 'All Tools' : cat}
          </Button>
        ))}
      </div>

      {/* Tools Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {filteredTools.map(tool => (
          <Card key={tool.id} className="hover:shadow-lg transition-shadow">
            <CardHeader className="pb-3">
              <div className="flex items-start justify-between">
                <div>
                  <CardTitle className="text-lg">{tool.name}</CardTitle>
                  <CardDescription>v{tool.version} • {tool.license}</CardDescription>
                </div>
                <Badge variant={tool.status === 'available' ? 'default' : 'secondary'} className="capitalize">
                  {tool.status.replace('_', ' ')}
                </Badge>
              </div>
            </CardHeader>
            <CardContent>
              <p className="text-sm text-muted-foreground mb-3">{tool.description}</p>
              
              <div className="mb-3">
                <p className="text-xs font-medium mb-1">Capabilities:</p>
                <div className="flex flex-wrap gap-1">
                  {tool.capabilities.slice(0, 4).map(cap => (
                    <Badge key={cap} variant="outline" className="text-xs">{cap}</Badge>
                  ))}
                  {tool.capabilities.length > 4 && (
                    <Badge variant="outline" className="text-xs">+{tool.capabilities.length - 4}</Badge>
                  )}
                </div>
              </div>

              <div>
                <p className="text-xs font-medium mb-1">MITRE Techniques:</p>
                <div className="flex flex-wrap gap-1">
                  {tool.mitreTechniques.slice(0, 3).map(t => (
                    <code key={t} className="px-1.5 py-0.5 bg-muted rounded text-xs font-mono">{t}</code>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}

// Phishing Manager Component
function PhishingManager({ campaigns, onLaunch }: { campaigns: PhishingCampaign[]; onLaunch: (data: any) => void }) {
  const [showCreate, setShowCreate] = useState(false);

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h3 className="text-lg font-semibold">Phishing Campaigns</h3>
          <p className="text-sm text-muted-foreground">Manage spear phishing simulations and track results</p>
        </div>
        <Dialog open={showCreate} onOpenChange={setShowCreate}>
          <DialogTrigger asChild>
            <Button>
              <MailWarning className="mr-2 h-4 w-4" />
              New Campaign
            </Button>
          </DialogTrigger>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Create Phishing Campaign</DialogTitle>
              <DialogDescription>Set up a new phishing simulation campaign</DialogDescription>
            </DialogHeader>
            <form onSubmit={(e) => {
              e.preventDefault();
              const formData = new FormData(e.currentTarget);
              onLaunch({
                campaignName: formData.get('campaignName') as string,
                template: formData.get('template') as string,
                sendImmediately: formData.get('sendImmediately') === 'on',
                targetList: [{ department: formData.get('department') as string, count: parseInt(formData.get('targetCount') as string), riskLevel: 'medium' }]
              });
              setShowCreate(false);
            }} className="space-y-4">
              <div className="space-y-2">
                <Label>Campaign Name</Label>
                <Input name="campaignName" placeholder="e.g., Q1 Security Awareness Test" required />
              </div>
              <div className="space-y-2">
                <Label>Template</Label>
                <Select name="template" defaultValue="password-reset">
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="password-reset">Password Reset Notification</SelectItem>
                    <SelectItem value="software-update">Critical Software Update</SelectItem>
                    <SelectItem value="document-share">Shared Document</SelectItem>
                    <SelectItem value="invoice">Invoice Received</SelectItem>
                    <SelectItem value="security-alert">Security Alert</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label>Target Department</Label>
                  <Input name="department" placeholder="e.g., Finance" required />
                </div>
                <div className="space-y-2">
                  <Label>Target Count</Label>
                  <Input name="targetCount" type="number" placeholder="25" required />
                </div>
              </div>
              <div className="flex items-center space-x-2">
                <input type="checkbox" id="sendImmediately" name="sendImmediately" className="rounded" />
                <Label htmlFor="sendImmediately">Send immediately (simulate)</Label>
              </div>
              <Button type="submit" className="w-full">
                <Send className="mr-2 h-4 w-4" />
                Launch Campaign
              </Button>
            </form>
          </DialogContent>
        </Dialog>
      </div>

      {/* Campaign Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {campaigns.map(campaign => (
          <Card key={campaign.id}>
            <CardHeader>
              <div className="flex items-start justify-between">
                <div>
                  <CardTitle className="text-lg">{campaign.name}</CardTitle>
                  <CardDescription>{campaign.template}</CardDescription>
                </div>
                <Badge variant={
                  campaign.status === 'completed' ? 'default' :
                  campaign.status === 'sending' ? 'destructive' :
                  campaign.status === 'scheduled' ? 'secondary' : 'outline'
                } className="capitalize">
                  {campaign.status}
                </Badge>
              </div>
            </CardHeader>
            <CardContent>
              {campaign.results ? (
                <div className="space-y-4">
                  <div className="grid grid-cols-4 gap-4 text-center">
                    <div>
                      <p className="text-2xl font-bold text-blue-600">{campaign.results.opened}</p>
                      <p className="text-xs text-muted-foreground">Opened ({campaign.results.openRate}%)</p>
                    </div>
                    <div>
                      <p className="text-2xl font-bold text-orange-600">{campaign.results.clicked}</p>
                      <p className="text-xs text-muted-foreground">Clicked ({campaign.results.clickRate}%)</p>
                    </div>
                    <div>
                      <p className="text-2xl font-bold text-red-600">{campaign.results.submitted}</p>
                      <p className="text-xs text-muted-foreground">Submitted ({campaign.results.submitRate}%)</p>
                    </div>
                    <div>
                      <p className="text-2xl font-bold text-green-600">{campaign.results.reported}</p>
                      <p className="text-xs text-muted-foreground">Reported ({campaign.results.reportRate}%)</p>
                    </div>
                  </div>
                  <Progress value={100 - campaign.results.clickRate * 2} className="h-2" />
                  <p className="text-xs text-muted-foreground text-center">
                    Security awareness score: {Math.round(100 - campaign.results.clickRate * 2)}%
                  </p>
                </div>
              ) : (
                <div className="text-center py-8 text-muted-foreground">
                  <Clock className="h-8 w-8 mx-auto mb-2 opacity-50" />
                  <p>Scheduled for {new Date(campaign.scheduledSend).toLocaleDateString()}</p>
                  <p className="text-sm">{campaign.targetList.reduce((sum, g) => sum + g.count, 0)} targets</p>
                </div>
              )}
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}

// Findings Tracker Component
function FindingsTracker({ findings, operations }: { findings: Finding[]; operations: Operation[] }) {
  const [severityFilter, setSeverityFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');

  const filteredFindings = findings.filter(f => 
    (severityFilter === 'all' || f.severity === severityFilter) &&
    (statusFilter === 'all' || f.status === statusFilter)
  );

  const getOpName = (opId: string) => operations.find(o => o.id === opId)?.name || 'Unknown';

  return (
    <div className="space-y-6">
      {/* Filters */}
      <div className="flex flex-wrap gap-4 items-center">
        <div className="flex items-center gap-2">
          <Label>Severity:</Label>
          <Select value={severityFilter} onValueChange={setSeverityFilter}>
            <SelectTrigger className="w-32"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All</SelectItem>
              <SelectItem value="critical">Critical</SelectItem>
              <SelectItem value="high">High</SelectItem>
              <SelectItem value="medium">Medium</SelectItem>
              <SelectItem value="low">Low</SelectItem>
              <SelectItem value="info">Info</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="flex items-center gap-2">
          <Label>Status:</Label>
          <Select value={statusFilter} onValueChange={setStatusFilter}>
            <SelectTrigger className="w-36"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All</SelectItem>
              <SelectItem value="open">Open</SelectItem>
              <SelectItem value="acknowledged">Acknowledged</SelectItem>
              <SelectItem value="remediated">Remediated</SelectItem>
              <SelectItem value="accepted_risk">Accepted Risk</SelectItem>
              <SelectItem value="false_positive">False Positive</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="ml-auto text-sm text-muted-foreground">
          Showing {filteredFindings.length} of {findings.length} findings
        </div>
      </div>

      {/* Findings Table */}
      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Severity</TableHead>
                <TableHead>Title</TableHead>
                <TableHead>Category</TableHead>
                <TableHead>CVSS</TableHead>
                <TableHead>Operation</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Date</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredFindings.map(finding => (
                <TableRow key={finding.id} className="cursor-pointer hover:bg-accent/50">
                  <TableCell>
                    <div className="flex items-center gap-2">
                      {getSeverityIcon(finding.severity)}
                      <span className="capitalize text-sm">{finding.severity}</span>
                    </div>
                  </TableCell>
                  <TableCell>
                    <div>
                      <p className="font-medium">{finding.title}</p>
                      {finding.cve && <code className="text-xs text-muted-foreground">{finding.cve}</code>}
                    </div>
                  </TableCell>
                  <TableCell>{finding.category}</TableCell>
                  <TableCell>
                    {finding.cvssScore ? (
                      <Badge variant={finding.cvssScore >= 9 ? 'destructive' : finding.cvssScore >= 7 ? 'outline' : 'secondary'}>
                        {finding.cvssScore}
                      </Badge>
                    ) : '-'}
                  </TableCell>
                  <TableCell className="text-sm">{getOpName(finding.operationId)}</TableCell>
                  <TableCell>
                    <Badge variant="outline" className="capitalize text-xs">
                      {finding.status.replace('_', ' ')}
                    </Badge>
                  </TableCell>
                  <TableCell className="text-sm text-muted-foreground">
                    {new Date(finding.discoveredAt).toLocaleDateString()}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}

// Report Generator Component
function ReportGenerator({ operations, findings }: { operations: Operation[]; findings: Finding[] }) {
  const [generating, setGenerating] = useState(false);
  const [report, setReport] = useState<any>(null);

  const handleGenerate = async () => {
    setGenerating(true);
    const data = await fetch(`/api/red-team-ops?XTransformPort=${PORT}/api/report/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operationId: operations[0]?.id })
    }).then(r => r.json());
    
    if (data.success) {
      setReport(data.report);
    }
    setGenerating(false);
  };

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="flex items-center gap-2">
                <FileText className="h-5 w-5" />
                Generate Engagement Report
              </CardTitle>
              <CardDescription>Create comprehensive red team engagement reports</CardDescription>
            </div>
            <Button onClick={handleGenerate} disabled={generating}>
              {generating ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Download className="mr-2 h-4 w-4" />}
              Generate Report
            </Button>
          </div>
        </CardHeader>
      </Card>

      {report && (
        <Card>
          <CardHeader>
            <CardTitle>Generated Report</CardTitle>
            <CardDescription>{report.operation?.name} - Generated {new Date(report.generatedAt).toLocaleString()}</CardDescription>
          </CardHeader>
          <CardContent>
            <ScrollArea className="h-[500px]">
              <pre className="whitespace-pre-wrap text-sm font-mono bg-muted p-4 rounded-lg">
                {report.executiveSummary}
              </pre>
            </ScrollArea>
            
            <Separator className="my-4" />
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <h4 className="font-semibold mb-2">Key Findings ({report.keyFindings?.length})</h4>
                <div className="space-y-2">
                  {report.keyFindings?.slice(0, 5).map((f: any, i: number) => (
                    <div key={i} className="p-3 rounded-lg border">
                      <div className="flex items-center gap-2 mb-1">
                        {getSeverityIcon(f.severity)}
                        <span className="font-medium capitalize">{f.severity}</span>
                        {f.cvssScore && <Badge variant="outline">CVSS: {f.cvssScore}</Badge>}
                      </div>
                      <p className="text-sm">{f.title}</p>
                    </div>
                  ))}
                </div>
              </div>
              
              <div>
                <h4 className="font-semibold mb-2">Recommendations</h4>
                <ul className="space-y-2">
                  {report.recommendations?.slice(0, 5).map((rec: string, i: number) => (
                    <li key={i} className="flex items-start gap-2 text-sm">
                      <CheckCircle className="h-4 w-4 text-green-600 mt-0.5 shrink-0" />
                      {rec}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// Rules of Engagement Component
function RulesOfEngagement() {
  const [roe, setRoe] = useState<any>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    fetch(`/api/red-team-ops?XTransformPort=${PORT}/api/rules-of-engagement`)
      .then(r => r.json())
      .then(data => setRoe(data.roe));
  }, []);

  const handleSave = async (formData: FormData) => {
    setSaving(true);
    await fetch(`/api/red-team-ops?XTransformPort=${PORT}/api/rules-of-engagement`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        scope: formData.get('scope')?.toString().split(',').map(s => s.trim()),
        excludedTargets: formData.get('excludedTargets')?.toString().split(',').map(s => s.trim()),
        timeWindow: { start: formData.get('startTime'), end: formData.get('endTime') },
        authorization: formData.get('authorization'),
        escalationContacts: formData.get('escalationContacts')?.toString().split(',').map(s => s.trim()),
        approvedTechniques: formData.get('approvedTechniques')?.toString().split(',').map(s => s.trim()),
        prohibitedActions: formData.get('prohibitedActions')?.toString().split(',').map(s => s.trim()),
        dataHandling: formData.get('dataHandling'),
        incidentResponse: formData.get('incidentResponse')
      })
    }).then(r => r.json()).then(data => setRoe(data.roe));
    setSaving(false);
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Shield className="h-5 w-5" />
          Rules of Engagement (ROE)
        </CardTitle>
        <CardDescription>Define the scope and constraints for red team operations</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={(e) => {
          e.preventDefault();
          handleSave(new FormData(e.currentTarget));
        }} className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="space-y-2">
              <Label htmlFor="scope">Scope (comma-separated)</Label>
              <Textarea id="scope" name="scope" placeholder="10.0.0.0/8, *.example.com" defaultValue={roe?.scope?.join(', ') || ''} rows={3} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="excludedTargets">Excluded Targets</Label>
              <Textarea id="excludedTargets" name="excludedTargets" placeholder="Production systems, HR database..." defaultValue={roe?.excludedTargets?.join(', ') || ''} rows={3} />
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div className="space-y-2">
              <Label htmlFor="startTime">Start Time</Label>
              <Input id="startTime" name="startTime" type="time" defaultValue={roe?.timeWindow?.start || '09:00'} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="endTime">End Time</Label>
              <Input id="endTime" name="endTime" type="time" defaultValue={roe?.timeWindow?.end || '17:00'} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="authorization">Authorization #</Label>
              <Input id="authorization" name="authorization" placeholder="AUTH-2024-001" defaultValue={roe?.authorization || ''} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="escalationContacts">Escalation Contacts</Label>
              <Input id="escalationContacts" name="escalationContacts" placeholder="ciso@example.com" defaultValue={roe?.escalationContacts?.join(', ') || ''} />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="space-y-2">
              <Label htmlFor="approvedTechniques">Approved Techniques</Label>
              <Textarea id="approvedTechniques" name="approvedTechniques" placeholder="Phishing, Password Attacks, SMB Relay" defaultValue={roe?.approvedTechniques?.join(', ') || ''} rows={3} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="prohibitedActions">Prohibited Actions</Label>
              <Textarea id="prohibitedActions" name="prohibitedActions" placeholder="DoS, Data Modification, Production Impact" defaultValue={roe?.prohibitedActions?.join(', ') || ''} rows={3} />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="space-y-2">
              <Label htmlFor="dataHandling">Data Handling Policy</Label>
              <Textarea id="dataHandling" name="dataHandling" placeholder="How to handle obtained data..." defaultValue={roe?.dataHandling || ''} rows={3} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="incidentResponse">Incident Response Procedure</Label>
              <Textarea id="incidentResponse" name="incidentResponse" placeholder="Contact info for incidents..." defaultValue={roe?.incidentResponse || ''} rows={3} />
            </div>
          </div>

          <Button type="submit" disabled={saving}>
            {saving ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Save className="mr-2 h-4 w-4" />}
            Save ROE
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

// Team Management Component
function TeamManagement({ members }: { members: TeamMember[] }) {
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
        {members.map(member => (
          <Card key={member.id} className="hover:shadow-lg transition-shadow">
            <CardContent className="p-6">
              <div className="flex items-start justify-between mb-4">
                <div className="flex items-center gap-3">
                  <div className={`w-10 h-10 rounded-full flex items-center justify-center text-white font-bold ${getStatusColor(member.status)}`}>
                    {member.name.split(' ').map(n => n[0]).join('')}
                  </div>
                  <div>
                    <h4 className="font-semibold">{member.name}</h4>
                    <Badge variant="outline" className="text-xs capitalize">{member.role}</Badge>
                  </div>
                </div>
                <div className={`w-3 h-3 rounded-full ${getStatusColor(member.status)}`} title={member.status} />
              </div>

              <div className="space-y-2">
                <div>
                  <p className="text-xs text-muted-foreground">Specializations</p>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {member.specializations.map(spec => (
                      <Badge key={spec} variant="secondary" className="text-xs">{spec}</Badge>
                    ))}
                  </div>
                </div>

                {member.certifications.length > 0 && (
                  <div>
                    <p className="text-xs text-muted-foreground">Certifications</p>
                    <div className="flex flex-wrap gap-1 mt-1">
                      {member.certifications.map(cert => (
                        <span key={cert} className="text-xs px-1.5 py-0.5 bg-green-50 text-green-700 rounded font-mono">{cert}</span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}

// Intelligence Hub Component
function IntelligenceHub() {
  const [domain, setDomain] = useState('');
  const [intelligence, setIntelligence] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const searchIntel = async () => {
    if (!domain) return;
    setLoading(true);
    const data = await fetch(`/api/red-team-ops?XTransformPort=${PORT}/api/intelligence/target?domain=${domain}`).then(r => r.json());
    if (data.success) {
      setIntelligence(data.intelligence);
    }
    setLoading(false);
  };

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Globe className="h-5 w-5" />
            Target Intelligence
          </CardTitle>
          <CardDescription>Gather and analyze intelligence on target organizations</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex gap-4">
            <Input
              placeholder="Enter domain (e.g., example.com)"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && searchIntel()}
              className="flex-1"
            />
            <Button onClick={searchIntel} disabled={loading}>
              {loading ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Search className="mr-2 h-4 w-4" />}
              Gather Intel
            </Button>
          </div>
        </CardContent>
      </Card>

      {intelligence && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Infrastructure</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                <div>
                  <p className="text-sm text-muted-foreground">IP Ranges</p>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {intelligence.ipRanges?.map((ip: string) => (
                      <code key={ip} className="px-2 py-1 bg-muted rounded text-sm">{ip}</code>
                    ))}
                  </div>
                </div>
                <div>
                  <p className="text-sm text-muted-foreground">Subdomains</p>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {intelligence.subdomains?.map((sub: string) => (
                      <code key={sub} className="px-2 py-1 bg-muted rounded text-sm">{sub}</code>
                    ))}
                  </div>
                </div>
                <div>
                  <p className="text-sm text-muted-foreground">Technologies</p>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {intelligence.technologies?.map((tech: string) => (
                      <Badge key={tech} variant="outline" className="text-xs">{tech}</Badge>
                    ))}
                  </div>
                </div>
                <div>
                  <p className="text-sm text-muted-foreground">Email Format</p>
                  <code className="px-2 py-1 bg-muted rounded text-sm">{intelligence.emailFormat}</code>
                </div>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">Threat Assessment</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-sm">Threat Level</span>
                  <Badge variant={
                    intelligence.threatLevel === 'critical' ? 'destructive' :
                    intelligence.threatLevel === 'high' ? 'outline' :
                    intelligence.threatLevel === 'medium' ? 'secondary' : 'default'
                  } className="capitalize">
                    {intelligence.threatLevel}
                  </Badge>
                </div>

                {intelligence.vulnerabilities?.length > 0 && (
                  <div>
                    <p className="text-sm text-muted-foreground mb-2">Known Vulnerabilities</p>
                    <div className="space-y-2">
                      {intelligence.vulnerabilities.map((vuln: any, i: number) => (
                        <div key={i} className="flex items-center justify-between p-2 rounded border">
                          <div>
                            <code className="text-sm font-mono">{vuln.cve}</code>
                            <span className="text-xs text-muted-foreground ml-2">{vuln.service}</span>
                          </div>
                          <Badge variant={vuln.cvss >= 9 ? 'destructive' : vuln.cvss >= 7 ? 'outline' : 'secondary'}>
                            CVSS {vuln.cvss}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div>
                  <p className="text-sm text-muted-foreground mb-2">Cloud Providers</p>
                  <div className="space-y-2">
                    {intelligence.cloudProviders?.map((cloud: any, i: number) => (
                      <div key={i} className="flex items-center gap-2">
                        <Cloud className="h-4 w-4" />
                        <span className="text-sm font-medium">{cloud.provider}</span>
                        <span className="text-xs text-muted-foreground">({cloud.region})</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}

// Calendar View Component
function CalendarView() {
  const [events, setEvents] = useState<any[]>([]);

  useEffect(() => {
    fetch(`/api/red-team-ops?XTransformPort=${PORT}/api/calendars`)
      .then(r => r.json())
      .then(data => setEvents(data.entries || []));
  }, []);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Calendar className="h-5 w-5" />
          Operations Calendar
        </CardTitle>
        <CardDescription>Schedule and track operation milestones</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="space-y-4">
          {events.map(event => (
            <div key={event.id} className="flex items-start gap-4 p-4 rounded-lg border">
              <div className="text-center min-w-[80px]">
                <p className="text-2xl font-bold">{new Date(event.date).getDate()}</p>
                <p className="text-xs text-muted-foreground uppercase">
                  {new Date(event.date).toLocaleDateString('en-US', { month: 'short' })}
                </p>
              </div>
              <div className="flex-1">
                <div className="flex items-center gap-2 mb-1">
                  <Badge variant="outline" className="capitalize">{event.type}</Badge>
                  {!event.allDay && (
                    <span className="text-xs text-muted-foreground">
                      {event.startTime} - {event.endTime}
                    </span>
                  )}
                </div>
                <h4 className="font-semibold">{event.title}</h4>
                <p className="text-sm text-muted-foreground">{event.description}</p>
              </div>
            </div>
          ))}
          
          {events.length === 0 && (
            <div className="text-center py-12 text-muted-foreground">
              <Calendar className="h-12 w-12 mx-auto mb-3 opacity-20" />
              <p>No upcoming events</p>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

// Execution Panel Component
function ExecutionPanel({ onExecute }: { onExecute: (type: string, data: any) => Promise<any> }) {
  const [execType, setExecType] = useState('recon');
  const [params, setParams] = useState({ target: '' });
  const [result, setResult] = useState<any>(null);
  const [executing, setExecuting] = useState(false);

  const execute = async () => {
    setExecuting(true);
    setResult(null);
    const res = await onExecute(execType, params);
    setResult(res);
    setExecuting(false);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Terminal className="h-5 w-5" />
            Execution Console
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label>Action Type</Label>
            <Select value={execType} onValueChange={setExecType}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="recon">Run Reconnaissance</SelectItem>
                <SelectItem value="scan">Vulnerability Scan</SelectItem>
                <SelectItem value="exploit">Run Exploit</SelectItem>
                <SelectItem value="post-exploit">Post-Exploitation</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-2">
            <Label htmlFor="target">Target</Label>
            <Input
              id="target"
              placeholder="IP address, hostname, or network range"
              value={params.target}
              onChange={(e) => setParams({ ...params, target: e.target.value })}
            />
          </div>

          {execType === 'exploit' && (
            <div className="space-y-2">
              <Label htmlFor="exploit">Exploit/CVE</Label>
              <Input
                id="exploit"
                placeholder="CVE-2021-44228 or exploit name"
                onChange={(e) => setParams({ ...params, exploit: e.target.value })}
              />
            </div>
          )}

          {execType === 'post-exploit' && (
            <div className="space-y-2">
              <Label htmlFor="action">Post-Exploit Action</Label>
              <Select defaultValue="enumerate" onValueChange={(v) => setParams({ ...params, action: v })}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="enumerate">Enumerate System</SelectItem>
                  <SelectItem value="credential-harvest">Harvest Credentials</SelectItem>
                  <SelectItem value="lateral-move">Lateral Movement</SelectItem>
                  <SelectItem value="persistence">Establish Persistence</SelectItem>
                </SelectContent>
              </Select>
            </div>
          )}

          <Button onClick={execute} disabled={executing || !params.target} className="w-full">
            {executing ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Zap className="mr-2 h-4 w-4" />}
            Execute
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <FileText className="h-5 w-5" />
            Execution Output
          </CardTitle>
        </CardHeader>
        <CardContent>
          {result ? (
            <ScrollArea className="h-[400px]">
              <pre className="text-sm font-mono bg-black text-green-400 p-4 rounded-lg whitespace-pre-wrap">
                {JSON.stringify(result, null, 2)}
              </pre>
            </ScrollArea>
          ) : (
            <div className="flex items-center justify-center h-[400px] text-muted-foreground">
              <div className="text-center">
                <Terminal className="h-12 w-12 mx-auto mb-3 opacity-20" />
                <p>Configure and run an execution to see output here</p>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// Missing icons that we need to add
function DoorOpen(props: any) { return <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}><path d="M18 21v-8a2 2 0 0 0-2-2H8a2 2 0 0 0-2 2v8"/><path d="M4 16V4a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v12"/><path d="m14 11-2 2-2-2"/><path d="m18 11-2 2-2-2"/><path d="m10 11-2 2-2-2"/></svg>; }
function Anchor(props: any) { return <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}><circle cx="12" cy="5" r="3"/><line x1="12" y1="22" x2="12" y2="8"/><path d="M5 12H2a10 10 0 0 0 20 0h-3"/></svg>; }
function ArrowUp(props: any) { return <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}><line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/></svg>; }
function MoveRight(props: any) { return <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>; }
function FolderOpen(props: any) { return <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}><path d="m6 14 1.45-2.9A2 2 0 0 1 9.24 10H20a2 2 0 0 1 1.94 2.5l-1.54 6a2 2 0 0 1-1.95 1.5H4a2 2 0 0 1-2-2V5c0-1.1.9-2 2-2h3.93a2 2 0 0 1 1.66.9l.82 1.2a2 2 0 0 0 1.66.9H18a2 2 0 0 1 2 2v2"/></svg>; }
function Upload(props: any) { return <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>; }
function Download(props: any) { return <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>; }
function Save(props: any) { return <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg>; }
function Loader2(props: any) { return <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>; }

export default RedTeamOpsDashboard;
