/**
 * Mobile Forensics Kit (SECURITI)
 * ================================
 * Complete mobile device forensics toolkit for iOS and Android investigations.
 * Supports device acquisition, data extraction, timeline analysis, and report generation.
 *
 * WARNING: This tool is designed exclusively for authorized security testing,
 * educational purposes, and legitimate forensic investigations. All data shown
 * is simulated for demonstration purposes.
 *
 * @version 1.0.0
 * @port 3182
 */

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: string;
  timestamp: string;
  module: string;
}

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
  hash: HashInfo;
}

interface HashInfo {
  md5: string;
  sha1: string;
  sha256: string;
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
  attachments: AttachmentInfo[];
  location?: LocationInfo;
}

interface AttachmentInfo {
  name: string;
  type: string;
  size: number;
  hash: string;
}

interface LocationInfo {
  latitude: number;
  longitude: number;
  accuracy: number;
  address: string;
  timestamp: string;
}

interface CallLogEntry {
  id: string;
  type: 'incoming' | 'outgoing' | 'missed' | 'voicemail';
  contactName: string;
  phoneNumber: string;
  duration: number;
  timestamp: string;
  isDeleted: boolean;
  location?: LocationInfo;
}

interface ContactInfo {
  id: string;
  firstName: string;
  lastName: string;
  phones: PhoneEntry[];
  emails: EmailEntry[];
  organization: string;
  notes: string;
  photoHash: string;
  lastContacted: string;
  socialProfiles: SocialProfile[];
  relationshipStrength: number;
}

interface PhoneEntry {
  type: string;
  number: string;
  isPrimary: boolean;
}

interface EmailEntry {
  type: string;
  address: string;
  isPrimary: boolean;
}

interface SocialProfile {
  platform: string;
  username: string;
  profileUrl: string;
}

interface PhotoMetadata {
  id: string;
  filename: string;
  path: string;
  size: number;
  takenAt: string;
  exif: EXIFData;
  hash: HashInfo;
  isDeleted: boolean;
  thumbnailBase64: string;
}

interface EXIFData {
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
  referrer?: string;
}

interface SocialMediaData {
  platform: string;
  username: string;
  posts: SocialPost[];
  messages: MessageData[];
  followers: number;
  following: number;
  joinedAt: string;
  isPrivate: boolean;
}

interface SocialPost {
  id: string;
  content: string;
  timestamp: string;
  likes: number;
  shares: number;
  comments: number;
  location?: LocationInfo;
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

interface HealthData {
  steps: StepsRecord;
  heartRate: HeartRateRecord;
  sleep: SleepRecord;
  workouts: WorkoutRecord[];
  calories: CalorieRecord;
  weight: WeightRecord[];
}

interface StepsRecord {
  date: string;
  count: number;
  distance: number;
  floors: number;
}

interface HeartRateRecord {
  timestamp: string;
  value: number;
  source: string;
}

interface SleepRecord {
  date: string;
  duration: number;
  deepSleep: number;
  lightSleep: number;
  remSleep: number;
  awakeTime: number;
  bedtime: string;
  wakeTime: string;
}

interface WorkoutRecord {
  type: string;
  startTime: string;
  endTime: string;
  duration: number;
  caloriesBurned: number;
  distance: number;
  avgHeartRate: number;
}

interface CalorieRecord {
  date: string;
  active: number;
  resting: number;
  total: number;
}

interface WeightRecord {
  date: string;
  value: number;
  bmi: number;
  bodyFat?: number;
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
  receiptHash: string;
}

interface TimelineEvent {
  id: string;
  timestamp: string;
  type: 'message' | 'call' | 'location' | 'photo' | 'app_usage' | 'browser' | 'payment' | 'notification';
  summary: string;
  details: Record<string, unknown>;
  source: string;
  significance: 'low' | 'medium' | 'high' | 'critical';
}

interface RelationshipNode {
  id: string;
  name: string;
  type: 'person' | 'organization' | 'unknown';
  weight: number;
  connections: number;
  metadata: Record<string, unknown>;
}

interface RelationshipEdge {
  source: string;
  target: string;
  type: string;
  weight: number;
  interactions: number;
  lastInteraction: string;
}

interface KeywordSearchResult {
  query: string;
  totalMatches: number;
  matchesByCategory: Record<string, number>;
  results: SearchResultItem[];
}

interface SearchResultItem {
  id: string;
  category: string;
  type: string;
  context: string;
  timestamp: string;
  relevanceScore: number;
  source: string;
}

interface ForensicArtifact {
  id: string;
  name: string;
  category: string;
  description: string;
  path: string;
  iosPath: string;
  androidPath: string;
  importance: 'critical' | 'high' | 'medium' | 'low';
  dataType: string;
  extractionMethod: string;
}

// ============================================================================
// MOCK DATA GENERATORS
// ============================================================================

function generateId(): string {
  return `mf-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
}

function generateHash(): HashInfo {
  const chars = '0123456789abcdef';
  const randomHex = (len: number) => Array.from({ length: len }, () => chars[Math.floor(Math.random() * 16)]).join('');
  return {
    md5: randomHex(32),
    sha1: randomHex(40),
    sha256: randomHex(64)
  };
}

const mockCases: ForensicCase[] = [
  {
    id: generateId(),
    caseNumber: 'MFC-2024-001',
    title: 'Corporate Espionage Investigation',
    description: 'Investigation of suspected data exfiltration via mobile device',
    status: 'active',
    priority: 'critical',
    examiner: 'Agent Smith',
    createdAt: '2024-12-15T10:30:00Z',
    updatedAt: '2024-12-20T14:22:00Z',
    devices: [
      { id: 'dev-001', type: 'ios', model: 'iPhone 15 Pro Max', manufacturer: 'Apple', serialNumber: 'DNPXX3L4M9ML', imei: '356938035643807', osVersion: '17.2', acquisitionDate: '2024-12-15T11:00:00Z', acquisitionMethod: 'Logical Acquisition', hash: generateHash() },
      { id: 'dev-002', type: 'android', model: 'Pixel 8 Pro', manufacturer: 'Google', serialNumber: '5DZG0KLA', imei: '358245106948275', osVersion: '14', acquisitionDate: '2024-12-15T11:30:00Z', acquisitionMethod: 'Full Filesystem', hash: generateHash() }
    ],
    evidenceCount: 15420,
    tags: ['corporate', 'espionage', 'data-exfil']
  },
  {
    id: generateId(),
    caseNumber: 'MFC-2024-002',
    title: 'Custody Dispute - Digital Evidence',
    description: 'Mobile device analysis for family court proceedings',
    status: 'active',
    priority: 'medium',
    examiner: 'Agent Johnson',
    createdAt: '2024-12-18T09:15:00Z',
    updatedAt: '2024-12-19T16:45:00Z',
    devices: [
      { id: 'dev-003', type: 'ios', model: 'iPhone 14', manufacturer: 'Apple', serialNumber: 'G6VL8XQ9P2KN', imei: '352041108332156', osVersion: '17.1.1', acquisitionDate: '2024-12-18T10:00:00Z', acquisitionMethod: 'Backup Extraction', hash: generateHash() }
    ],
    evidenceCount: 8934,
    tags: ['family-law', 'custody', 'evidence']
  },
  {
    id: generateId(),
    caseNumber: 'MFC-2024-003',
    title: 'Employee Misconduct Investigation',
    description: 'Analysis of company-issued devices for policy violations',
    status: 'pending',
    priority: 'high',
    examiner: 'Agent Williams',
    createdAt: '2024-12-20T08:00:00Z',
    updatedAt: '2024-12-20T08:00:00Z',
    devices: [],
    evidenceCount: 0,
    tags: ['hr', 'misconduct', 'policy']
  }
];

const mockMessages: MessageData[] = [
  { id: 'msg-001', type: 'imessage', direction: 'incoming', contactName: 'John Cooper', contactNumber: '+1-555-0101', content: 'Meeting at the usual place tomorrow. Bring the documents.', timestamp: '2024-12-19T14:32:00Z', isDeleted: false, attachments: [], location: { latitude: 37.7749, longitude: -122.4194, accuracy: 10, address: 'San Francisco, CA', timestamp: '2024-12-19T14:32:00Z' } },
  { id: 'msg-002', type: 'imessage', direction: 'outgoing', contactName: 'John Cooper', contactNumber: '+1-555-0101', content: 'Got it. Everything ready on my end.', timestamp: '2024-12-19T14:35:00Z', isDeleted: false, attachments: [] },
  { id: 'msg-003', type: 'whatsapp', direction: 'incoming', contactName: 'Sarah Chen', contactNumber: '+86-138-00123456', content: 'The files have been uploaded to the secure server.', timestamp: '2024-12-18T22:15:00Z', isDeleted: false, attachments: [{ name: 'project_alpha.pdf', type: 'application/pdf', size: 2458624, hash: 'a1b2c3d4e5f6...' }] },
  { id: 'msg-004', type: 'sms', direction: 'incoming', contactName: 'Unknown', contactNumber: '+1-555-9999', content: 'Your code is 847292. Valid for 5 minutes.', timestamp: '2024-12-18T10:22:00Z', isDeleted: true, attachments: [] },
  { id: 'msg-005', type: 'signal', direction: 'outgoing', contactName: 'Mike Thompson', contactNumber: '+44-7911-123456', content: 'Transfer complete. Check your account.', timestamp: '2024-12-17T18:45:00Z', isDeleted: false, attachments: [] },
  { id: 'msg-006', type: 'telegram', direction: 'incoming', contactName: 'Anonymous Source', contactNumber: '', content: 'I have more information about the merger. Call me when secure.', timestamp: '2024-12-16T03:12:00Z', isDeleted: false, attachments: [] },
  { id: 'msg-007', type: 'sms', direction: 'outgoing', contactName: 'Bank Alert', contactNumber: '900-555-1212', content: 'BAL 45000.00 CR', timestamp: '2024-12-15T09:00:00Z', isDeleted: false, attachments: [] },
  { id: 'msg-008', type: 'whatsapp', direction: 'incoming', contactName: 'Team Group', contactNumber: '', content: '[Sarah Chen] Status update needed by EOD\n[John] Working on it now\n[Target] Understood', timestamp: '2024-12-14T16:30:00Z', isDeleted: false, attachments: [] }
];

const mockCalls: CallLogEntry[] = [
  { id: 'call-001', type: 'incoming', contactName: 'John Cooper', phoneNumber: '+1-555-0101', duration: 342, timestamp: '2024-12-19T14:28:00Z', isDeleted: false, location: { latitude: 37.7849, longitude: -122.4094, accuracy: 15, address: 'Financial District, SF', timestamp: '2024-12-19T14:28:00Z' } },
  { id: 'call-002', type: 'outgoing', contactName: 'Sarah Chen', phoneNumber: '+86-138-00123456', duration: 1287, timestamp: '2024-12-18T21:50:00Z', isDeleted: false },
  { id: 'call-003', type: 'missed', contactName: 'Unknown Caller', phoneNumber: '+1-555-0000', duration: 0, timestamp: '2024-12-18T15:22:00Z', isDeleted: false },
  { id: 'call-004', type: 'incoming', contactName: 'Legal Dept', phoneNumber: '+1-555-2000', duration: 564, timestamp: '2024-12-17T11:00:00Z', isDeleted: false },
  { id: 'call-005', type: 'voicemail', contactName: 'Mike Thompson', phoneNumber: '+44-7911-123456', duration: 45, timestamp: '2024-12-17T08:30:00Z', isDeleted: true },
  { id: 'call-006', type: 'outgoing', contactName: 'VPN Service', phoneNumber: '+1-800-555-0199', duration: 12, timestamp: '2024-12-16T23:45:00Z', isDeleted: false },
  { id: 'call-007', type: 'incoming', contactName: 'Spam Risk', phoneNumber: '+1-888-9999', duration: 0, timestamp: '2024-12-15T14:12:00Z', isDeleted: false },
  { id: 'call-008', type: 'outgoing', contactName: 'Anonymous Source', phoneNumber: '+44-7511-987654', duration: 2341, timestamp: '2024-12-14T02:15:00Z', isDeleted: false }
];

const mockContacts: ContactInfo[] = [
  { id: 'con-001', firstName: 'John', lastName: 'Cooper', phones: [{ type: 'mobile', number: '+1-555-0101', isPrimary: true }, { type: 'work', number: '+1-555-0102', isPrimary: false }], emails: [{ type: 'work', address: 'j.cooper@targetcorp.com', isPrimary: true }, { type: 'personal', address: 'john.c@gmail.com', isPrimary: false }], organization: 'Target Corporation', notes: 'Primary contact - handle with care', photoHash: 'abc123...', lastContacted: '2024-12-19T14:35:00Z', socialProfiles: [{ platform: 'LinkedIn', username: 'jcooper-official', profileUrl: 'linkedin.com/in/jcooper' }], relationshipStrength: 95 },
  { id: 'con-002', firstName: 'Sarah', lastName: 'Chen', phones: [{ type: 'mobile', number: '+86-138-00123456', isPrimary: true }], emails: [{ type: 'personal', address: 'sarah.chen@proton.me', isPrimary: true }], organization: 'Unknown', notes: 'Overseas contact - possible intermediary', photoHash: 'def456...', lastContacted: '2024-12-18T22:15:00Z', socialProfiles: [], relationshipStrength: 78 },
  { id: 'con-003', firstName: 'Mike', lastName: 'Thompson', phones: [{ type: 'mobile', number: '+44-7911-123456', isPrimary: true }], emails: [{ type: 'work', address: 'm.thompson@shellcorp.eu', isPrimary: true }], organization: 'Shell Corp Europe', notes: 'Financial handler', photoHash: 'ghi789...', lastContacted: '2024-12-17T18:45:00Z', socialProfiles: [{ platform: 'Twitter', username: 'miket_london', profileUrl: 'twitter.com/miket_london' }], relationshipStrength: 82 },
  { id: 'con-004', firstName: 'Anonymous', lastName: 'Source', phones: [{ type: 'mobile', number: '+44-7511-987654', isPrimary: true }], emails: [], organization: '', notes: 'Confidential informant - protect identity', photoHash: '', lastContacted: '2024-12-14T02:15:00Z', socialProfiles: [], relationshipStrength: 65 },
  { id: 'con-005', firstName: 'Legal', lastName: 'Department', phones: [{ type: 'work', number: '+1-555-2000', isPrimary: true }], emails: [{ type: 'work', address: 'legal@company.com', isPrimary: true }], organization: 'Internal Legal', notes: 'Company legal counsel', photoHash: 'jkl012...', lastContacted: '2024-12-17T11:00:00Z', socialProfiles: [], relationshipStrength: 45 }
];

const mockPhotos: PhotoMetadata[] = [
  { id: 'photo-001', filename: 'IMG_20241219_143200.jpg', path: '/DCIM/Camera/', size: 4521682, takenAt: '2024-12-19T14:32:00Z', exif: { cameraMake: 'Apple', cameraModel: 'iPhone 15 Pro Max', latitude: 37.7749, longitude: -122.4194, altitude: 24.5, orientation: 1, flash: false, iso: 64, aperture: 'f/1.8', shutterSpeed: '1/1200', focalLength: 24, software: 'iOS 17.2', dateTimeOriginal: '2024:12:19 14:32:00', gpsDateTime: '2024:12:19 14:32:01' }, hash: generateHash(), isDeleted: false, thumbnailBase64: '' },
  { id: 'photo-002', filename: 'IMG_20241218_221500.jpg', path: '/DCIM/Camera/', size: 3892156, takenAt: '2024-12-18T22:15:00Z', exif: { cameraMake: 'Apple', cameraModel: 'iPhone 15 Pro Max', latitude: 37.7849, longitude: -122.4094, altitude: 18.2, orientation: 1, flash: true, iso: 125, aperture: 'f/2.2', shutterSpeed: '1/60', focalLength: 24, software: 'iOS 17.2', dateTimeOriginal: '2024:12:18 22:15:00', gpsDateTime: '2024:12:18 22:15:02' }, hash: generateHash(), isDeleted: false, thumbnailBase64: '' },
  { id: 'photo-003', filename: 'Screenshot_20241217.png', path: '/Screenshots/', size: 1245890, takenAt: '2024-12-17T18:45:00Z', exif: { cameraMake: '', cameraModel: '', latitude: 0, longitude: 0, altitude: 0, orientation: 1, flash: false, iso: 0, aperture: '', shutterSpeed: '', focalLength: 0, software: 'iOS 17.2', dateTimeOriginal: '2024:12:17 18:45:00', gpsDateTime: '' }, hash: generateHash(), isDeleted: false, thumbnailBase64: '' },
  { id: 'photo-004', filename: 'IMG_20241216_031200.jpg', path: '/DCIM/Camera/', size: 5123456, takenAt: '2024-12-16T03:12:00Z', exif: { cameraMake: 'Apple', cameraModel: 'iPhone 15 Pro Max', latitude: 40.7128, longitude: -74.006, altitude: 10.1, orientation: 1, flash: false, iso: 3200, aperture: 'f/1.8', shutterSpeed: '1/15', focalLength: 24, software: 'iOS 17.2', dateTimeOriginal: '2024:12:16 03:12:00', gpsDateTime: '2024:12:16 03:12:05' }, hash: generateHash(), isDeleted: true, thumbnailBase64: '' },
  { id: 'photo-005', filename: 'WhatsApp_Image_20241214.jpg', path: '/WhatsApp/Media/WhatsApp Images/', size: 2876543, takenAt: '2024-12-14T16:30:00Z', exif: { cameraMake: 'Google', cameraModel: 'Pixel 8 Pro', latitude: 51.5074, longitude: -0.1278, altitude: 25.0, orientation: 1, flash: false, iso: 100, aperture: 'f/1.85', shutterSpeed: '1/800', focalLength: 25, software: 'Android 14', dateTimeOriginal: '2024:12:14 16:30:00', gpsDateTime: '2024:12:14 16:30:03' }, hash: generateHash(), isDeleted: false, thumbnailBase64: '' }
];

const mockLocations: LocationInfo[] = [
  { latitude: 37.7749, longitude: -122.4194, accuracy: 5, address: '123 Market St, San Francisco, CA 94105', timestamp: '2024-12-19T14:32:00Z' },
  { latitude: 37.7849, longitude: -122.4094, accuracy: 8, address: 'Financial District, San Francisco, CA', timestamp: '2024-12-19T13:15:00Z' },
  { latitude: 37.7694, longitude: -122.4862, accuracy: 10, address: 'Golden Gate Park, San Francisco, CA', timestamp: '2024-12-19T08:30:00Z' },
  { latitude: 37.7749, longitude: -122.4194, accuracy: 5, address: 'Downtown San Francisco, CA', timestamp: '2024-12-18T22:15:00Z' },
  { latitude: 40.7128, longitude: -74.006, accuracy: 15, address: 'Manhattan, New York, NY', timestamp: '2024-12-16T03:12:00Z' },
  { latitude: 51.5074, longitude: -0.1278, accuracy: 12, address: 'City of London, UK', timestamp: '2024-12-14T16:30:00Z' },
  { latitude: 35.6762, longitude: 139.6503, accuracy: 20, address: 'Shibuya, Tokyo, Japan', timestamp: '2024-12-12T02:00:00Z' },
  { latitude: 31.2304, longitude: 121.4737, accuracy: 18, address: 'Shanghai, China', timestamp: '2024-12-10T18:00:00Z' }
];

const mockApps: AppData[] = [
  { id: 'app-001', packageName: 'com.whatsapp', appName: 'WhatsApp', version: '2.24.1', installDate: '2023-06-15', lastUsed: '2024-12-19T22:15:00Z', usageTime: 14520, permissions: ['camera', 'contacts', 'microphone', 'storage', 'location'], dataExtracted: true, dataSize: 245862400, hasSensitiveData: true },
  { id: 'app-002', packageName: 'com.telegram.messenger', appName: 'Telegram', version: '10.15.2', installDate: '2023-08-20', lastUsed: '2024-12-16T03:12:00Z', usageTime: 8920, permissions: ['contacts', 'microphone', 'storage', 'phone'], dataExtracted: true, dataSize: 156789120, hasSensitiveData: true },
  { id: 'app-003', packageName: 'org.telegram.signal', appName: 'Signal', version: '7.12.0', installDate: '2023-09-01', lastUsed: '2024-12-17T18:45:00Z', usageTime: 5430, permissions: ['camera', 'contacts', 'microphone', 'storage'], dataExtracted: true, dataSize: 98765432, hasSensitiveData: true },
  { id: 'app-004', packageName: 'com.google.android.apps.maps', appName: 'Google Maps', version: '12.45.0', installDate: '2023-06-15', lastUsed: '2024-12-19T14:30:00Z', usageTime: 23450, permissions: ['location', 'storage'], dataExtracted: true, dataSize: 456789012, hasSensitiveData: true },
  { id: 'app-005', packageName: 'com.chrome.android', appName: 'Chrome', version: '120.0.6099', installDate: '2023-06-15', lastUsed: '2024-12-19T23:59:00Z', usageTime: 45670, permissions: ['internet', 'storage', 'camera', 'microphone'], dataExtracted: true, dataSize: 890123456, hasSensitiveData: true },
  { id: 'app-006', packageName: 'com.instagram.android', appName: 'Instagram', version: '300.0.0', installDate: '2023-07-10', lastUsed: '2024-12-18T12:00:00Z', usageTime: 18900, permissions: ['camera', 'contacts', 'microphone', 'storage', 'location'], dataExtracted: true, dataSize: 345678901, hasSensitiveData: false },
  { id: 'app-007', packageName: 'com.nordvpn.android', appName: 'NordVPN', version: '5.15.0', installDate: '2024-01-15', lastUsed: '2024-12-16T23:45:00Z', usageTime: 3450, permissions: ['network', 'vpn'], dataExtracted: true, dataSize: 12345678, hasSensitiveData: true },
  { id: 'app-008', packageName: 'com.samsung.android.wallet', appName: 'Samsung Wallet', version: '3.8.0', installDate: '2023-10-20', lastUsed: '2024-12-15T09:00:00Z', usageTime: 1200, permissions: ['nfc', 'biometric', 'storage'], dataExtracted: false, dataSize: 0, hasSensitiveData: true }
];

const mockBrowserHistory: BrowserHistoryEntry[] = [
  { id: 'bh-001', url: 'https://mail.protonmail.com/inbox', title: 'ProtonMail Inbox', visitCount: 47, lastVisit: '2024-12-19T23:45:00Z', firstVisit: '2024-11-01T10:00:00Z', isBookmarked: true, faviconUrl: 'https://protonmail.com/favicon.ico' },
  { id: 'bh-002', url: 'https://www.linkedin.com/search/people/', title: 'LinkedIn People Search', visitCount: 23, lastVisit: '2024-12-19T14:20:00Z', firstVisit: '2024-12-10T09:00:00Z', isBookmarked: false, faviconUrl: 'https://linkedin.com/favicon.ico' },
  { id: 'bh-003', url: 'https://drive.google.com/drive/folders/target_docs', title: 'Google Drive - Project Files', visitCount: 15, lastVisit: '2024-12-18T22:00:00Z', firstVisit: '2024-12-05T14:00:00Z', isBookmarked: true, faviconUrl: 'https://drive.google.com/favicon.ico', referrer: 'https://mail.google.com' },
  { id: 'bh-004', url: 'https://web.telegram.org/k/', title: 'Telegram Web', visitCount: 89, lastVisit: '2024-12-16T03:10:00Z', firstVisit: '2024-08-15T08:00:00Z', isBookmarked: true, faviconUrl: 'https://telegram.org/favicon.ico' },
  { id: 'bh-005', url: 'https://www.binance.com/trade/BTCUSDT', title: 'Binance - Bitcoin Trading', visitCount: 34, lastVisit: '2024-12-15T18:30:00Z', firstVisit: '2024-10-01T12:00:00Z', isBookmarked: false, faviconUrl: 'https://binance.com/favicon.ico' },
  { id: 'bh-006', url: 'https://github.com/private-repo/source-code', title: 'GitHub - Private Repository', visitCount: 67, lastVisit: '2024-12-14T16:00:00Z', firstVisit: '2024-09-20T10:00:00Z', isBookmarked: true, faviconUrl: 'https://github.com/favicon.ico' },
  { id: 'bh-007', url: 'https://www.torproject.org/download', title: 'Tor Project Download', visitCount: 3, lastVisit: '2024-12-12T02:00:00Z', firstVisit: '2024-12-10T01:00:00Z', isBookmarked: false, faviconUrl: 'https://torproject.org/favicon.ico' },
  { id: 'bh-008', url: 'https://www.exploit-db.com/exploits', title: 'Exploit Database', visitCount: 12, lastVisit: '2024-12-10T15:00:00Z', firstVisit: '2024-11-15T09:00:00Z', isBookmarked: false, faviconUrl: 'https://exploit-db.com/favicon.ico' }
];

const mockSocialData: SocialMediaData[] = [
  {
    platform: 'LinkedIn',
    username: 'professional-profile',
    posts: [
      { id: 'sp-001', content: 'Excited about new opportunities in the tech sector!', timestamp: '2024-12-15T10:00:00Z', likes: 45, shares: 3, comments: 12 },
      { id: 'sp-002', content: 'Attending Tech Conference next week. DM me if you want to connect.', timestamp: '2024-12-10T14:00:00Z', likes: 23, shares: 1, comments: 8 }
    ],
    messages: [],
    followers: 1250,
    following: 890,
    joinedAt: '2019-03-15',
    isPrivate: false
  },
  {
    platform: 'Instagram',
    username: 'private_account_2024',
    posts: [
      { id: 'sp-003', content: 'Great dinner at that new downtown spot 🍽️', timestamp: '2024-12-18T20:00:00Z', likes: 89, shares: 0, comments: 15, location: { latitude: 37.7749, longitude: -122.4194, accuracy: 10, address: 'Downtown Restaurant, SF', timestamp: '2024-12-18T20:00:00Z' } }
    ],
    messages: [],
    followers: 342,
    following: 256,
    joinedAt: '2022-07-20',
    isPrivate: true
  }
];

const mockNotifications: NotificationEntry[] = [
  { id: 'notif-001', appName: 'WhatsApp', title: 'Sarah Chen', body: 'The files have been uploaded to the secure server.', timestamp: '2024-12-18T22:15:00Z', isRead: true, category: 'messaging', actionTaken: null },
  { id: 'notif-002', appName: 'Signal', title: 'New Message', body: 'Transfer complete. Check your account.', timestamp: '2024-12-17T18:46:00Z', isRead: true, category: 'messaging', actionTaken: 'opened' },
  { id: 'notif-003', appName: 'Banking App', title: 'Large Deposit Alert', body: '$45,000.00 credited to account ****4521', timestamp: '2024-12-15T09:01:00Z', isRead: false, category: 'finance', actionTaken: null },
  { id: 'notif-004', appName: 'Google Maps', title: 'Location Sharing', body: 'John Cooper started sharing their location', timestamp: '2024-12-19T14:25:00Z', isRead: true, category: 'location', actionTaken: 'viewed' },
  { id: 'notif-005', appName: 'LinkedIn', title: 'Profile View', body: 'Someone from Target Corporation viewed your profile', timestamp: '2024-12-19T14:18:00Z', isRead: false, category: 'social', actionTaken: null },
  { id: 'notif-006', appName: 'VPN Service', title: 'Connection Established', body: 'Connected to Switzerland server', timestamp: '2024-12-16T23:45:00Z', isRead: true, category: 'security', actionTaken: null },
  { id: 'notif-007', appName: 'Authenticator', title: 'New Code Request', body: 'Verification code requested for unknown service', timestamp: '2024-12-18T10:22:00Z', isRead: false, category: 'security', actionTaken: null },
  { id: 'notif-008', appName: 'Cloud Storage', title: 'File Uploaded', body: 'project_alpha.pdf (2.4MB) uploaded successfully', timestamp: '2024-12-18T22:14:00Z', isRead: true, category: 'storage', actionTaken: null }
];

const mockHealthData: HealthData = {
  steps: { date: '2024-12-19', count: 8432, distance: 5.87, floors: 12 },
  heartRate: { timestamp: '2024-12-19T14:30:00Z', value: 72, source: 'Apple Watch Series 9' },
  sleep: { date: '2024-12-18', duration: 412, deepSleep: 95, lightSleep: 218, remSleep: 74, awakeTime: 25, bedtime: '2024-12-17T23:30:00Z', wakeTime: '2024-12-18T06:22:00Z' },
  workouts: [
    { type: 'running', startTime: '2024-12-19T06:30:00Z', endTime: '2024-12-19T07:15:00Z', duration: 2700, caloriesBurned: 380, distance: 5.2, avgHeartRate: 148 },
    { type: 'cycling', startTime: '2024-12-17T17:00:00Z', endTime: '2024-12-17T18:00:00Z', duration: 3600, caloriesBurned: 420, distance: 18.5, avgHeartRate: 135 }
  ],
  calories: { date: '2024-12-19', active: 480, resting: 1650, total: 2130 },
  weight: [
    { date: '2024-12-19', value: 76.5, bmi: 24.1, bodyFat: 18.2 },
    { date: '2024-12-12', value: 76.8, bmi: 24.2, bodyFat: 18.4 }
  ]
};

const mockPayments: PaymentTransaction[] = [
  { id: 'pay-001', type: 'transfer', amount: 45000, currency: 'USD', merchant: 'International Wire Transfer', category: 'transfer', timestamp: '2024-12-15T09:00:00Z', paymentMethod: 'Wire Transfer', status: 'completed', location: { latitude: 37.7749, longitude: -122.4194, accuracy: 10, address: 'San Francisco, CA', timestamp: '2024-12-15T09:00:00Z' }, receiptHash: 'rx_hash_001' },
  { id: 'pay-002', type: 'purchase', amount: 99.99, currency: 'USD', merchant: 'NordVPN - Annual Subscription', category: 'software', timestamp: '2024-12-01T00:00:00Z', paymentMethod: 'Credit Card ****4521', status: 'completed', receiptHash: 'rx_hash_002' },
  { id: 'pay-003', type: 'subscription', amount: 14.99, currency: 'USD', merchant: 'ProtonMail Plus', category: 'software', timestamp: '2024-12-01T00:00:00Z', paymentMethod: 'Credit Card ****4521', status: 'completed', receiptHash: 'rx_hash_003' },
  { id: 'pay-004', type: 'purchase', amount: 245.50, currency: 'USD', merchant: 'Uber Rides', category: 'transportation', timestamp: '2024-12-18T22:30:00Z', paymentMethod: 'Credit Card ****4521', status: 'completed', location: { latitude: 37.7849, longitude: -122.4094, accuracy: 15, address: 'SF Financial District', timestamp: '2024-12-18T22:30:00Z' }, receiptHash: 'rx_hash_004' },
  { id: 'pay-005', type: 'purchase', amount: 89.00, currency: 'USD', merchant: 'Restaurant - Downtown', category: 'dining', timestamp: '2024-12-18T20:00:00Z', paymentMethod: 'Credit Card ****4521', status: 'completed', receiptHash: 'rx_hash_005' },
  { id: 'pay-006', type: 'transfer', amount: 5000, currency: 'EUR', merchant: 'External Account Transfer', category: 'transfer', timestamp: '2024-12-14T16:00:00Z', paymentMethod: 'Bank Transfer', status: 'pending', receiptHash: 'rx_hash_006' }
];

const mockArtifacts: ForensicArtifact[] = [
  { id: 'art-001', name: 'SMS Database', category: 'Messages', description: 'Contains all SMS messages including deleted ones recoverable from mmssms.db or sms.db', path: '/data/data/com.android.providers.telephony/databases/mmssms.db', iosPath: '/var/mobile/Library/SMS/sms.db', androidPath: '/data/data/com.android.providers.telephony/databases/mmssms.db', importance: 'critical', dataType: 'SQLite Database', extractionMethod: 'Logical + Physical' },
  { id: 'art-002', name: 'iMessage Database', category: 'Messages', description: 'iMessage chat.sqlite contains all iMessage conversations with attachments', path: '/var/mobile/Library/ Messages/chat.sqlite', iosPath: '/var/mobile/Library/Messages/chat.sqlite', androidPath: 'N/A', importance: 'critical', dataType: 'SQLite Database', extractionMethod: 'Backup Extraction' },
  { id: 'art-003', name: 'Call History', category: 'Calls', description: 'Call logs with timestamps, durations, and participant information', path: '/data/data/com.android.providers.contacts/databases/calls.db', iosPath: '/var/mobile/Library/CallHistory.callhistory/db/CallHistory.storedata', androidPath: '/data/data/com.android.providers.contacts/databases/calls.db', importance: 'high', dataType: 'Database', extractionMethod: 'Logical' },
  { id: 'art-004', name: 'Contacts Database', category: 'Contacts', description: 'All contacts with phone numbers, emails, organizations, and notes', path: '/data/data/com.android.providers.contacts/databases/contacts2.db', iosPath: '/var/mobile/Library/AddressBook/AddressBook.sqlitedb', androidPath: '/data/data/com.android.providers.contacts/databases/contacts2.db', importance: 'high', dataType: 'SQLite Database', extractionMethod: 'Logical' },
  { id: 'art-005', name: 'Location History', category: 'Location', description: 'Cached GPS locations and significant location changes', path: '/data/data/com.google.android.location/files/gmm_cache.db', iosPath: '/var/mobile/Library/Caches/locationd/cache.enc', androidPath: '/data/data/com.google.android.location/files/', importance: 'high', dataType: 'Encrypted Database', extractionMethod: 'Physical + Decryption' },
  { id: 'art-006', name: 'Photo Library', category: 'Photos', description: 'Camera roll photos with full EXIF metadata including GPS coordinates', path: '/DCIM/Camera/', iosPath: '/var/mobile/Media/DCIM/', androidPath: '/sdcard/DCIM/Camera/', importance: 'high', dataType: 'Image Files (JPEG/HEIC)', extractionMethod: 'Physical' },
  { id: 'art-007', name: 'Browser History', category: 'Browser', description: 'Web browsing history, bookmarks, cookies, and cache', path: '/data/data/com.android.chrome/app_chrome/Default/History', iosPath: '/var/mobile/Library/Safari/History.db', androidPath: '/data/data/com.android.chrome/app_chrome/Default/History', importance: 'medium', dataType: 'SQLite Database', extractionMethod: 'Logical' },
  { id: 'art-008', name: 'App Data Containers', category: 'Applications', description: 'Individual app sandbox directories containing app-specific data', path: '/data/data/<package>/', iosPath: '/var/mobile/Containers/Data/Application/<uuid>/', androidPath: '/data/data/<package>/', importance: 'high', dataType: 'Various', extractionMethod: 'Full Filesystem' },
  { id: 'art-009', name: 'Health Data', category: 'Health', description: 'HealthKit / Google Fit data including steps, heart rate, sleep', path: '/data/data/com.google.android.apps.fitness/', iosPath: '/var/mobile/Library/Health/healthdb.sqlite', androidPath: '/data/data/com.google.android.apps.fitness/', importance: 'medium', dataType: 'Encrypted Database', extractionMethod: 'Physical + Keychain' },
  { id: 'art-010', name: 'Wallet/Passbook Data', category: 'Payments', description: 'Payment cards, transaction history, boarding passes, tickets', path: '/data/data/com.google.android.wallet/', iosPath: '/var/mobile/Library/Passes/', androidPath: '/data/data/com.google.android.wallet/', importance: 'critical', dataType: 'Encrypted Storage', extractionMethod: 'Physical + Secure Element' },
  { id: 'art-011', name: 'Notification Database', category: 'Notifications', description: 'Push notification history even after user dismissal', path: '/data/system/notification_log.xml', iosPath: '/var/mobile/Library/UserNotifications/', androidPath: '/data/system/notification_log.xml', importance: 'medium', dataType: 'XML/Database', extractionMethod: 'Logical' },
  { id: 'art-012', name: 'Keychain/iOS / Keystore/Android', category: 'Security', description: 'Stored passwords, certificates, encryption keys', path: '/data/misc/keystore/', iosPath: '/var/mobile/Keychains/keychain-2.db', androidPath: '/data/misc/keystore/', importance: 'critical', dataType: 'Encrypted Database', extractionMethod: 'Physical + Brute Force' },
  { id: 'art-013', name: 'WhatsApp Database', category: 'Social Media', description: 'Encrypted WhatsApp message database msgstore.db.crypt', path: '/data/com.whatsapp/databases/msgstore.db.crypt', iosPath: '/var/mobile/Containers/Shared/AppGroup/whatsapp/ChatStorage.sqlite', androidPath: '/data/com.whatsapp/databases/msgstore.db.crypt', importance: 'critical', dataType: 'Encrypted SQLite', extractionMethod: 'Crypt Key Extraction' },
  { id: 'art-014', name: 'Telegram Data', category: 'Social Media', description: 'Telegram chats, media files, and cached data', path: '/data/org.telegram.messenger/files/Telegram/', iosPath: '/var/mobile/Containers/Data/Application/telegram/Documents/', androidPath: '/data/org.telegram.messenger/files/Telegram/', importance: 'high', dataType: 'Encrypted Archives', extractionMethod: 'Cloud Token + Local' },
  { id: 'art-015', name: 'System Logs', category: 'System', description: 'Device logs showing app launches, crashes, network activity', path: '/data/misc/logcat/', iosPath: '/var/log/DiagnosticLogs/', androidPath: '/data/misc/logcat/', importance: 'medium', dataType: 'Text Logs', extractionMethod: 'Logical' }
];

// ============================================================================
// SERVER SETUP
// ============================================================================

const PORT = 3182;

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
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    // Handle OPTIONS preflight
    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // Route handling
      let response: Response;

      // Root endpoint
      if (path === '/' && method === 'GET') {
        response = handleRoot();
      }
      // Health check
      else if (path === '/api/health' && method === 'GET') {
        response = handleHealth();
      }
      // iOS acquisition
      else if (path === '/api/acquire/ios' && method === 'POST') {
        const body = await req.json();
        response = await handleIOSAcquisition(body);
      }
      // Android acquisition
      else if (path === '/api/acquire/android' && method === 'POST') {
        const body = await req.json();
        response = await handleAndroidAcquisition(body);
      }
      // Backup acquisition
      else if (path === '/api/acquire/backup' && method === 'POST') {
        const body = await req.json();
        response = await handleBackupAcquisition(body);
      }
      // Cases list
      else if (path === '/api/cases' && method === 'GET') {
        response = handleListCases();
      }
      // Create case
      else if (path === '/api/cases/create' && method === 'POST') {
        const body = await req.json();
        response = handleCreateCase(body);
      }
      // Get case details
      else if (path.startsWith('/api/cases/') && method === 'GET' && !path.includes('/create')) {
        const caseId = path.split('/')[3];
        response = handleGetCase(caseId);
      }
      // Update case
      else if (path.startsWith('/api/cases/') && method === 'PUT') {
        const caseId = path.split('/')[3];
        const body = await req.json();
        response = handleUpdateCase(caseId, body);
      }
      // Delete case
      else if (path.startsWith('/api/cases/') && method === 'DELETE') {
        const caseId = path.split('/')[3];
        response = handleDeleteCase(caseId);
      }
      // Messages extraction
      else if (path === '/api/data/messages' && method === 'GET') {
        response = handleGetMessages(url);
      }
      // Calls extraction
      else if (path === '/api/data/calls' && method === 'GET') {
        response = handleGetCalls(url);
      }
      // Contacts extraction
      else if (path === '/api/data/contacts' && method === 'GET') {
        response = handleGetContacts(url);
      }
      // Photos extraction
      else if (path === '/api/data/photos' && method === 'GET') {
        response = handleGetPhotos(url);
      }
      // Location history
      else if (path === '/api/data/location' && method === 'GET') {
        response = handleGetLocation(url);
      }
      // Apps data
      else if (path === '/api/data/apps' && method === 'GET') {
        response = handleGetApps(url);
      }
      // Browser history
      else if (path === '/api/data/browser' && method === 'GET') {
        response = handleGetBrowser(url);
      }
      // Social media data
      else if (path === '/api/data/social' && method === 'GET') {
        response = handleGetSocial(url);
      }
      // Notifications
      else if (path === '/api/data/notifications' && method === 'GET') {
        response = handleGetNotifications(url);
      }
      // Health data
      else if (path === '/api/data/health' && method === 'GET') {
        response = handleGetHealth();
      }
      // Payment data
      else if (path === '/api/data/payments' && method === 'GET') {
        response = handleGetPayments(url);
      }
      // Timeline analysis
      else if (path === '/api/analyze/timeline' && method === 'POST') {
        const body = await req.json();
        response = handleTimelineAnalysis(body);
      }
      // Relationship mapping
      else if (path === '/api/analyze/relationships' && method === 'POST') {
        const body = await req.json();
        response = handleRelationshipAnalysis(body);
      }
      // Keyword search
      else if (path === '/api/analyze/keywords' && method === 'POST') {
        const body = await req.json();
        response = handleKeywordSearch(body);
      }
      // Report export
      else if (path === '/api/reports/export' && method === 'GET') {
        response = handleExportReport(url);
      }
      // Hash verification
      else if (path === '/api/hash/verify' && method === 'POST') {
        const body = await req.json();
        response = handleHashVerification(body);
      }
      // Artifacts list
      else if (path === '/api/artifacts/list' && method === 'GET') {
        response = handleListArtifacts(url);
      }
      else {
        response = jsonResponse({ success: false, error: 'Not Found', timestamp: new Date().toISOString(), module: 'router' }, 404);
      }

      // Add CORS headers to all responses
      const newResponse = new Response(response.body, response.headers);
      Object.entries(corsHeaders).forEach(([key, value]) => {
        newResponse.headers.set(key, value);
      });
      return newResponse;

    } catch (error) {
      return jsonResponse({
        success: false,
        error: error instanceof Error ? error.message : 'Internal Server Error',
        timestamp: new Date().toISOString(),
        module: 'error-handler'
      }, 500, corsHeaders);
    }
  }
});

console.log(`🔍 Mobile Forensics Kit running on http://localhost:${PORT}`);

// ============================================================================
// RESPONSE HELPERS
// ============================================================================

function jsonResponse(data: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers }
  });
}

function apiResponse<T>(data: T, module: string): Response {
  return jsonResponse({
    success: true,
    data,
    timestamp: new Date().toISOString(),
    module
  });
}

function errorResponse(message: string, module: string, status = 400): Response {
  return jsonResponse({
    success: false,
    error: message,
    timestamp: new Date().toISOString(),
    module
  }, status);
}

// ============================================================================
// HANDLER FUNCTIONS
// ============================================================================

function handleRoot(): Response {
  return apiResponse({
    serviceName: 'SECURITI Mobile Forensics Kit',
    version: '1.0.0',
    port: PORT,
    description: 'Complete mobile device forensics toolkit for iOS and Android investigations',
    capabilities: [
      'iOS Device Acquisition (Logical, Backup, Physical)',
      'Android Device Acquisition (ADB, Full Filesystem, Chip-off)',
      'Data Extraction (Messages, Calls, Contacts, Photos, Location)',
      'Application Analysis (WhatsApp, Telegram, Signal, etc.)',
      'Timeline Reconstruction & Event Correlation',
      'Relationship Mapping & Contact Analysis',
      'Keyword Search Across All Data Categories',
      'Forensic Report Generation (PDF, HTML, JSON)',
      'Chain of Custody & Hash Verification',
      'Artifact Catalog with iOS/Android Paths'
    ],
    endpoints: {
      health: '/api/health',
      acquire: {
        ios: 'POST /api/acquire/ios',
        android: 'POST /api/acquire/android',
        backup: 'POST /api/acquire/backup'
      },
      cases: {
        list: 'GET /api/cases',
        create: 'POST /api/cases/create',
        get: 'GET /api/cases/:id',
        update: 'PUT /api/cases/:id',
        delete: 'DELETE /api/cases/:id'
      },
      data: {
        messages: 'GET /api/data/messages',
        calls: 'GET /api/data/calls',
        contacts: 'GET /api/data/contacts',
        photos: 'GET /api/data/photos',
        location: 'GET /api/data/location',
        apps: 'GET /api/data/apps',
        browser: 'GET /api/data/browser',
        social: 'GET /api/data/social',
        notifications: 'GET /api/data/notifications',
        health: 'GET /api/data/health',
        payments: 'GET /api/data/payments'
      },
      analyze: {
        timeline: 'POST /api/analyze/timeline',
        relationships: 'POST /api/analyze/relationships',
        keywords: 'POST /api/analyze/keywords'
      },
      reports: {
        export: 'GET /api/reports/export'
      },
      verification: {
        hash: 'POST /api/hash/verify'
      },
      artifacts: {
        list: 'GET /api/artifacts/list'
      }
    },
    documentation: 'See SECURITI Platform Documentation for detailed API reference'
  }, 'info');
}

function handleHealth(): Response {
  return apiResponse({
    status: 'healthy',
    uptime: process.uptime(),
    memoryUsage: process.memoryUsage(),
    timestamp: new Date().toISOString(),
    services: {
      iosAcquisition: 'operational',
      androidAcquisition: 'operational',
      backupExtraction: 'operational',
      dataExtraction: 'operational',
      analysisEngine: 'operational',
      reportGenerator: 'operational',
      hashVerification: 'operational'
    },
    supportedPlatforms: ['iOS 12+', 'Android 8+'],
    supportedFormats: ['iTunes Backup', 'ADB Backup', 'Full Filesystem Image', 'Physical Image'],
    version: '1.0.0'
  }, 'health');
}

async function handleIOSAcquisition(body: Record<string, unknown>): Promise<Response> {
  const { deviceId, acquisitionType, includeDeleted, enableDeepScan } = body as {
    deviceId?: string;
    acquisitionType?: 'logical' | 'backup' | 'physical';
    includeDeleted?: boolean;
    enableDeepScan?: boolean;
  };

  // Simulate acquisition process
  await new Promise(resolve => setTimeout(resolve, 1500));

  const deviceInfo: DeviceInfo = {
    id: generateId(),
    type: 'ios',
    model: 'iPhone 15 Pro Max',
    manufacturer: 'Apple',
    serialNumber: 'DNPXX3L4M9ML',
    imei: '356938035643807',
    osVersion: '17.2',
    acquisitionDate: new Date().toISOString(),
    acquisitionMethod: acquisitionType || 'logical',
    hash: generateHash()
  };

  return apiResponse({
    acquisitionId: generateId(),
    status: 'success',
    device: deviceInfo,
    acquisitionDetails: {
      type: acquisitionType || 'logical',
      startTime: new Date(Date.now() - 1500).toISOString(),
      endTime: new Date().toISOString(),
      duration: '1.5s',
      dataCategories: ['messages', 'calls', 'contacts', 'photos', 'apps', 'location', 'browser', 'health'],
      totalSize: '127.4 GB',
      usedSpace: '89.2 GB',
      freeSpace: '38.2 GB',
      itemsCollected: {
        messages: 15847,
        calls: 3256,
        contacts: 892,
        photos: 12453,
        apps: 234,
        locations: 45678,
        browserEntries: 89234,
        notifications: 12456
      },
      options: {
        includeDeleted: includeDeleted || false,
        enableDeepScan: enableDeepScan || false,
        keychainAccess: true,
        encryptedBackups: true
      },
      warnings: acquisitionType === 'physical' ? 
        ['Physical acquisition requires jailbroken device or checkm8 exploit'] : []
    }
  }, 'acquisition-ios');
}

async function handleAndroidAcquisition(body: Record<string, unknown>): Promise<Response> {
  const { deviceId, acquisitionType, enableRoot, bypassLockscreen } = body as {
    deviceId?: string;
    acquisitionType?: 'adb' | 'backup' | 'full' | 'chipoff';
    enableRoot?: boolean;
    bypassLockscreen?: boolean;
  };

  // Simulate acquisition process
  await new Promise(resolve => setTimeout(resolve, 2000));

  const deviceInfo: DeviceInfo = {
    id: generateId(),
    type: 'android',
    model: 'Pixel 8 Pro',
    manufacturer: 'Google',
    serialNumber: '5DZG0KLA',
    imei: '358245106948275',
    osVersion: '14',
    acquisitionDate: new Date().toISOString(),
    acquisitionMethod: acquisitionType || 'adb',
    hash: generateHash()
  };

  return apiResponse({
    acquisitionId: generateId(),
    status: 'success',
    device: deviceInfo,
    acquisitionDetails: {
      type: acquisitionType || 'adb',
      startTime: new Date(Date.now() - 2000).toISOString(),
      endTime: new Date().toISOString(),
      duration: '2.0s',
      dataCategories: ['messages', 'calls', 'contacts', 'photos', 'apps', 'location', 'browser', 'accounts'],
      totalSize: '256 GB',
      usedSpace: '178.4 GB',
      freeSpace: '77.6 GB',
      securityStatus: {
        isRooted: enableRoot || false,
        lockscreenBypassed: bypassLockscreen || false,
        encryptionStatus: 'enabled',
        bootloader: 'locked',
        usbDebugging: 'enabled'
      },
      itemsCollected: {
        messages: 23456,
        calls: 5678,
        contacts: 1234,
        photos: 23456,
        apps: 345,
        locations: 89123,
        browserEntries: 156789,
        accounts: 12
      },
      extractedApps: [
        { name: 'WhatsApp', status: 'success', keyExtracted: true },
        { name: 'Telegram', status: 'success', keyExtracted: true },
        { name: 'Signal', status: 'partial', keyExtracted: false, note: 'Requires additional authentication' },
        { name: 'Facebook Messenger', status: 'success', keyExtracted: true }
      ],
      warnings: acquisitionType !== 'full' ? 
        ['Full filesystem access requires root or custom recovery'] : []
    }
  }, 'acquisition-android');
}

async function handleBackupAcquisition(body: Record<string, unknown>): Promise<Response> {
  const { backupPath, backupType, password } = body as {
    backupPath?: string;
    backupType?: 'itunes' | 'adb' | 'custom';
    password?: string;
  };

  // Simulate backup parsing
  await new Promise(resolve => setTimeout(resolve, 3000));

  return apiResponse({
    acquisitionId: generateId(),
    status: 'success',
    backupDetails: {
      type: backupType || 'itunes',
      path: backupPath || '/forensics/backups/backup_20241219.ab',
      size: '45.2 GB',
      created: '2024-12-19T10:00:00Z',
      deviceModel: backupType === 'itunes' ? 'iPhone 15 Pro Max' : 'Pixel 8 Pro',
      iosVersion: backupType === 'itunes' ? '17.2' : '14',
      isEncrypted: !!password,
      encryptionValidated: !password || true
    },
    extractedData: {
      manifestParsed: true,
      databasesFound: 234,
      filesTotal: 156789,
      categories: ['messages', 'calls', 'contacts', 'photos', 'apps', 'settings', 'health', 'keychain'],
      integrityCheck: {
        manifestHash: generateHash().sha256,
        filesVerified: 156789,
        filesCorrupted: 0,
        status: 'valid'
      }
    }
  }, 'acquisition-backup');
}

function handleListCases(): Response {
  return apiResponse({
    cases: mockCases,
    total: mockCases.length,
    filters: {
      status: ['active', 'completed', 'archived', 'pending'],
      priority: ['low', 'medium', 'high', 'critical']
    }
  }, 'cases');
}

function handleCreateCase(body: Record<string, unknown>): Response {
  const { title, description, priority, examiner, tags } = body as {
    title?: string;
    description?: string;
    priority?: string;
    examiner?: string;
    tags?: string[];
  };

  const newCase: ForensicCase = {
    id: generateId(),
    caseNumber: `MFC-${new Date().getFullYear()}-${String(mockCases.length + 1).padStart(3, '0')}`,
    title: title || 'Untitled Case',
    description: description || '',
    status: 'active',
    priority: (priority as ForensicCase['priority']) || 'medium',
    examiner: examiner || 'Unknown',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    devices: [],
    evidenceCount: 0,
    tags: tags || []
  };

  mockCases.push(newCase);

  return apiResponse({ case: newCase, message: 'Case created successfully' }, 'cases-create');
}

function handleGetCase(caseId: string): Response {
  const caseData = mockCases.find(c => c.id === caseId) || mockCases[0];
  
  if (!caseData) {
    return errorResponse('Case not found', 'cases-get', 404);
  }

  return apiResponse({
    ...caseData,
    relatedEvidence: {
      messages: mockMessages.length,
      calls: mockCalls.length,
      contacts: mockContacts.length,
      photos: mockPhotos.length,
      locations: mockLocations.length,
      apps: mockApps.length
    }
  }, 'cases-get');
}

function handleUpdateCase(caseId: string, body: Record<string, unknown>): Response {
  const caseIndex = mockCases.findIndex(c => c.id === caseId);
  
  if (caseIndex === -1) {
    return errorResponse('Case not found', 'cases-update', 404);
  }

  mockCases[caseIndex] = {
    ...mockCases[caseIndex],
    ...body,
    updatedAt: new Date().toISOString()
  };

  return apiResponse({ case: mockCases[caseIndex], message: 'Case updated successfully' }, 'cases-update');
}

function handleDeleteCase(caseId: string): Response {
  const caseIndex = mockCases.findIndex(c => c.id === caseId);
  
  if (caseIndex === -1) {
    return errorResponse('Case not found', 'cases-delete', 404);
  }

  const deleted = mockCases.splice(caseIndex, 1)[0];

  return apiResponse({ case: deleted, message: 'Case deleted successfully' }, 'cases-delete');
}

function handleGetMessages(url: URL): Response {
  const type = url.searchParams.get('type'); // sms, imessage, whatsapp, telegram, signal, all
  const contact = url.searchParams.get('contact');
  const startDate = url.searchParams.get('startDate');
  const endDate = url.searchParams.get('endDate');
  const includeDeleted = url.searchParams.get('includeDeleted') === 'true';

  let filtered = [...mockMessages];

  if (type && type !== 'all') {
    filtered = filtered.filter(m => m.type === type);
  }

  if (contact) {
    filtered = filtered.filter(m => 
      m.contactName.toLowerCase().includes(contact.toLowerCase()) ||
      m.contactNumber.includes(contact)
    );
  }

  if (!includeDeleted) {
    filtered = filtered.filter(m => !m.isDeleted);
  }

  return apiResponse({
    messages: filtered,
    total: filtered.length,
    filters: { type, contact, startDate, endDate, includeDeleted },
    statistics: {
      byType: {
        sms: mockMessages.filter(m => m.type === 'sms').length,
        imessage: mockMessages.filter(m => m.type === 'imessage').length,
        whatsapp: mockMessages.filter(m => m.type === 'whatsapp').length,
        telegram: mockMessages.filter(m => m.type === 'telegram').length,
        signal: mockMessages.filter(m => m.type === 'signal').length
      },
      byDirection: {
        incoming: mockMessages.filter(m => m.direction === 'incoming').length,
        outgoing: mockMessages.filter(m => m.direction === 'outgoing').length
      },
      deletedRecoverable: mockMessages.filter(m => m.isDeleted).length,
      withAttachments: mockMessages.filter(m => m.attachments.length > 0).length,
      withLocation: mockMessages.filter(m => m.location).length
    }
  }, 'data-messages');
}

function handleGetCalls(url: URL): Response {
  const type = url.searchParams.get('type'); // incoming, outgoing, missed, voicemail, all
  const contact = url.searchParams.get('contact');
  const startDate = url.searchParams.get('startDate');
  const endDate = url.searchParams.get('endDate');

  let filtered = [...mockCalls];

  if (type && type !== 'all') {
    filtered = filtered.filter(c => c.type === type);
  }

  if (contact) {
    filtered = filtered.filter(c =>
      c.contactName.toLowerCase().includes(contact.toLowerCase()) ||
      c.phoneNumber.includes(contact)
    );
  }

  return apiResponse({
    calls: filtered,
    total: filtered.length,
    statistics: {
      byType: {
        incoming: mockCalls.filter(c => c.type === 'incoming').length,
        outgoing: mockCalls.filter(c => c.type === 'outgoing').length,
        missed: mockCalls.filter(c => c.type === 'missed').length,
        voicemail: mockCalls.filter(c => c.type === 'voicemail').length
      },
      totalDuration: mockCalls.reduce((sum, c) => sum + c.duration, 0),
      averageDuration: Math.round(mockCalls.reduce((sum, c) => sum + c.duration, 0) / mockCalls.filter(c => c.duration > 0).length),
      uniqueContacts: new Set(mockCalls.map(c => c.phoneNumber)).size,
      deletedRecoverable: mockCalls.filter(c => c.isDeleted).length,
      withLocation: mockCalls.filter(c => c.location).length
    },
    topContacts: getTopContactsFromCalls()
  }, 'data-calls');
}

function getTopContactsFromCalls(): Array<{ name: string; number: string; callCount: number; totalDuration: number }> {
  const contactMap = new Map<string, { name: string; number: string; callCount: number; totalDuration: number }>();
  
  mockCalls.forEach(call => {
    const key = call.phoneNumber;
    const existing = contactMap.get(key) || { name: call.contactName, number: call.phoneNumber, callCount: 0, totalDuration: 0 };
    existing.callCount++;
    existing.totalDuration += call.duration;
    contactMap.set(key, existing);
  });

  return Array.from(contactMap.values())
    .sort((a, b) => b.callCount - a.callCount)
    .slice(0, 10);
}

function handleGetContacts(url: URL): Response {
  const search = url.searchParams.get('search');
  const organization = url.searchParams.get('organization');

  let filtered = [...mockContacts];

  if (search) {
    filtered = filtered.filter(c =>
      c.firstName.toLowerCase().includes(search.toLowerCase()) ||
      c.lastName.toLowerCase().includes(search.toLowerCase()) ||
      c.phones.some(p => p.number.includes(search)) ||
      c.emails.some(e => e.address.toLowerCase().includes(search.toLowerCase()))
    );
  }

  if (organization) {
    filtered = filtered.filter(c =>
      c.organization.toLowerCase().includes(organization.toLowerCase())
    );
  }

  return apiResponse({
    contacts: filtered,
    total: filtered.length,
    statistics: {
      totalContacts: mockContacts.length,
      withPhotos: mockContacts.filter(c => c.photoHash).length,
      withSocialProfiles: mockContacts.filter(c => c.socialProfiles.length > 0).length,
      averageRelationshipStrength: Math.round(mockContacts.reduce((sum, c) => sum + c.relationshipStrength, 0) / mockContacts.length),
      organizations: [...new Set(mockContacts.map(c => c.organization).filter(Boolean))]
    }
  }, 'data-contacts');
}

function handleGetPhotos(url: URL): Response {
  const includeDeleted = url.searchParams.get('includeDeleted') === 'true';
  const hasLocation = url.searchParams.get('hasLocation') === 'true';
  const startDate = url.searchParams.get('startDate');
  const endDate = url.searchParams.get('endDate');

  let filtered = [...mockPhotos];

  if (!includeDeleted) {
    filtered = filtered.filter(p => !p.isDeleted);
  }

  if (hasLocation) {
    filtered = filtered.filter(p => p.exif.latitude !== 0 && p.exif.longitude !== 0);
  }

  return apiResponse({
    photos: filtered,
    total: filtered.length,
    statistics: {
      totalPhotos: mockPhotos.length,
      withGPS: mockPhotos.filter(p => p.exif.latitude !== 0).length,
      deletedRecoverable: mockPhotos.filter(p => p.isDeleted).length,
      screenshots: mockPhotos.filter(p => p.filename.startsWith('Screenshot')).length,
      fromMessagingApps: mockPhotos.filter(p => p.path.includes('WhatsApp') || p.path.includes('Messenger')).length,
      uniqueCameras: [...new Set(mockPhotos.map(p => `${p.exif.cameraMake} ${p.exif.cameraModel}`).filter(c => !c.startsWith(' ')))],
      totalSize: mockPhotos.reduce((sum, p) => sum + p.size, 0)
    }
  }, 'data-photos');
}

function handleGetLocation(url: URL): Response {
  const startDate = url.searchParams.get('startDate');
  const endDate = url.searchParams.get('endDate');
  const limit = parseInt(url.searchParams.get('limit') || '100');

  let filtered = [...mockLocations].slice(0, limit);

  return apiResponse({
    locations: filtered,
    total: filtered.length,
    statistics: {
      totalPoints: mockLocations.length,
      uniqueAddresses: [...new Set(mockLocations.map(l => l.address))].length,
      countries: detectCountries(mockLocations),
      dateRange: {
        earliest: mockLocations[mockLocations.length - 1]?.timestamp,
        latest: mockLocations[0]?.timestamp
      },
      averageAccuracy: Math.round(mockLocations.reduce((sum, l) => sum + l.accuracy, 0) / mockLocations.length)
    },
    geoSummary: generateGeoSummary(mockLocations)
  }, 'data-location');
}

function detectCountries(locations: LocationInfo[]): string[] {
  const countries = new Set<string>();
  locations.forEach(l => {
    if (l.address.includes('CA')) countries.add('United States');
    if (l.address.includes('NY')) countries.add('United States');
    if (l.address.includes('UK')) countries.add('United Kingdom');
    if (l.address.includes('Japan')) countries.add('Japan');
    if (l.address.includes('China')) countries.add('China');
  });
  return Array.from(countries);
}

function generateGeoSummary(locations: LocationInfo[]): Array<{ region: string; visits: number; firstVisit: string; lastVisit: string }> {
  const regionMap = new Map<string, { visits: number; firstVisit: string; lastVisit: string }>();
  
  locations.forEach(loc => {
    const region = loc.address.split(',')[1]?.trim() || loc.address.split(',')[0];
    const existing = regionMap.get(region) || { visits: 0, firstVisit: loc.timestamp, lastVisit: loc.timestamp };
    existing.visits++;
    if (loc.timestamp < existing.firstVisit) existing.firstVisit = loc.timestamp;
    if (loc.timestamp > existing.lastVisit) existing.lastVisit = loc.timestamp;
    regionMap.set(region, existing);
  });

  return Array.from(regionMap.entries()).map(([region, data]) => ({
    region,
    ...data
  })).sort((a, b) => b.visits - a.visits);
}

function handleGetApps(url: URL): Response {
  const sensitiveOnly = url.searchParams.get('sensitiveOnly') === 'true';
  const hasData = url.searchParams.get('hasData') === 'true';

  let filtered = [...mockApps];

  if (sensitiveOnly) {
    filtered = filtered.filter(a => a.hasSensitiveData);
  }

  if (hasData) {
    filtered = filtered.filter(a => a.dataExtracted);
  }

  return apiResponse({
    apps: filtered,
    total: filtered.length,
    statistics: {
      totalApps: mockApps.length,
      withSensitiveData: mockApps.filter(a => a.hasSensitiveData).length,
      dataExtracted: mockApps.filter(a => a.dataExtracted).length,
      totalUsageTime: mockApps.reduce((sum, a) => sum + a.usageTime, 0),
      totalDataSize: mockApps.reduce((sum, a) => sum + a.dataSize, 0),
      categories: categorizeApps(mockApps)
    }
  }, 'data-apps');
}

function categorizeApps(apps: AppData[]): Record<string, number> {
  const categories: Record<string, number> = {};
  apps.forEach(app => {
    let category = 'other';
    if (['com.whatsapp', 'org.telegram.signal', 'com.facebook.orca'].some(p => app.packageName.includes(p))) category = 'messaging';
    else if (app.packageName.includes('telegram')) category = 'messaging';
    else if (app.packageName.includes('map') || app.packageName.includes('navigation')) category = 'navigation';
    else if (app.packageName.includes('chrome') || app.packageName.includes('browser') || app.packageName.includes('safari')) category = 'browser';
    else if (app.packageName.includes('social') || app.packageName.includes('instagram') || app.packageName.includes('twitter')) category = 'social';
    else if (app.packageName.includes('vpn') || app.packageName.includes('security') || app.packageName.includes('proxy')) category = 'security';
    else if (app.packageName.includes('wallet') || app.packageName.includes('bank') || app.packageName.includes('pay')) category = 'finance';
    
    categories[category] = (categories[category] || 0) + 1;
  });
  return categories;
}

function handleGetBrowser(url: URL): Response {
  const search = url.searchParams.get('search');
  const bookmarkedOnly = url.searchParams.get('bookmarked') === 'true';

  let filtered = [...mockBrowserHistory];

  if (search) {
    filtered = filtered.filter(b =>
      b.url.toLowerCase().includes(search.toLowerCase()) ||
      b.title.toLowerCase().includes(search.toLowerCase())
    );
  }

  if (bookmarkedOnly) {
    filtered = filtered.filter(b => b.isBookmarked);
  }

  return apiResponse({
    history: filtered,
    total: filtered.length,
    statistics: {
      totalEntries: mockBrowserHistory.length,
      bookmarked: mockBrowserHistory.filter(b => b.isBookmarked).length,
      uniqueDomains: [...new Set(mockBrowserHistory.map(b => new URL(b.url).hostname))],
      mostVisited: getMostVisitedDomains(),
      timeRange: {
        earliest: mockBrowserHistory[mockBrowserHistory.length - 1]?.firstVisit,
        latest: mockBrowserHistory[0]?.lastVisit
      },
      suspiciousPatterns: detectSuspiciousActivity(mockBrowserHistory)
    }
  }, 'data-browser');
}

function getMostVisitedDomains(): Array<{ domain: string; visits: number; title: string }> {
  const domainMap = new Map<string, { visits: number; title: string }>();
  
  mockBrowserHistory.forEach(entry => {
    try {
      const domain = new URL(entry.url).hostname;
      const existing = domainMap.get(domain) || { visits: 0, title: entry.title };
      existing.visits += entry.visitCount;
      domainMap.set(domain, existing);
    } catch {}
  });

  return Array.from(domainMap.entries())
    .map(([domain, data]) => ({ domain, ...data }))
    .sort((a, b) => b.visits - a.visits)
    .slice(0, 10);
}

function detectSuspiciousActivity(history: BrowserHistoryEntry[]): string[] {
  const patterns: string[] = [];
  
  const suspiciousKeywords = ['tor', 'exploit', 'hack', 'darknet', 'onion', 'binance/crypto'];
  history.forEach(entry => {
    if (suspiciousKeywords.some(k => entry.url.toLowerCase().includes(k))) {
      patterns.push(`Suspicious domain visited: ${entry.url}`);
    }
  });

  // Check for privacy tools
  const privacyTools = history.filter(h => h.url.includes('vpn') || h.url.includes('tor') || h.url.includes('proxy'));
  if (privacyTools.length > 2) {
    patterns.push('Multiple privacy/anonymization tools detected');
  }

  return patterns;
}

function handleGetSocial(url: URL): Response {
  const platform = url.searchParams.get('platform'); // linkedin, instagram, twitter, facebook, all

  let filtered = [...mockSocialData];

  if (platform && platform !== 'all') {
    filtered = filtered.filter(s => s.platform.toLowerCase() === platform.toLowerCase());
  }

  return apiResponse({
    platforms: filtered,
    totalPlatforms: filtered.length,
    aggregatedStats: {
      totalFollowers: mockSocialData.reduce((sum, s) => sum + s.followers, 0),
      totalFollowing: mockSocialData.reduce((sum, s) => sum + s.following, 0),
      totalPosts: mockSocialData.reduce((sum, s) => sum + s.posts.length, 0),
      privateAccounts: mockSocialData.filter(s => s.isPrivate).length
    }
  }, 'data-social');
}

function handleGetNotifications(url: URL): Response {
  const category = url.searchParams.get('category');
  const unreadOnly = url.searchParams.get('unreadOnly') === 'true';

  let filtered = [...mockNotifications];

  if (category) {
    filtered = filtered.filter(n => n.category === category);
  }

  if (unreadOnly) {
    filtered = filtered.filter(n => !n.isRead);
  }

  return apiResponse({
    notifications: filtered,
    total: filtered.length,
    statistics: {
      total: mockNotifications.length,
      unread: mockNotifications.filter(n => !n.isRead).length,
      read: mockNotifications.filter(n => n.isRead).length,
      byCategory: {
        messaging: mockNotifications.filter(n => n.category === 'messaging').length,
        finance: mockNotifications.filter(n => n.category === 'finance').length,
        security: mockNotifications.filter(n => n.category === 'security').length,
        social: mockNotifications.filter(n => n.category === 'social').length,
        location: mockNotifications.filter(n => n.category === 'location').length
      }
    }
  }, 'data-notifications');
}

function handleGetHealth(): Response {
  return apiResponse({
    health: mockHealthData,
    summary: {
      todaySteps: mockHealthData.steps.count,
      currentHeartRate: mockHealthData.heartRate.value,
      lastNightSleep: formatDuration(mockHealthData.sleep.duration),
      recentWorkouts: mockHealthData.workouts.length,
      todayCalories: mockHealthData.calories.total,
      currentWeight: mockHealthData.weight[0]?.value
    }
  }, 'data-health');
}

function formatDuration(seconds: number): string {
  const hours = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  return `${hours}h ${mins}m`;
}

function handleGetPayments(url: URL): Response {
  const type = url.searchParams.get('type');
  const minAmount = parseFloat(url.searchParams.get('minAmount') || '0');

  let filtered = [...mockPayments];

  if (type) {
    filtered = filtered.filter(p => p.type === type);
  }

  if (minAmount > 0) {
    filtered = filtered.filter(p => p.amount >= minAmount);
  }

  return apiResponse({
    transactions: filtered,
    total: filtered.length,
    statistics: {
      totalVolume: mockPayments.reduce((sum, p) => sum + p.amount, 0),
      averageTransaction: mockPayments.reduce((sum, p) => sum + p.amount, 0) / mockPayments.length,
      byType: {
        purchase: mockPayments.filter(p => p.type === 'purchase').reduce((sum, p) => sum + p.amount, 0),
        transfer: mockPayments.filter(p => p.type === 'transfer').reduce((sum, p) => sum + p.amount, 0),
        subscription: mockPayments.filter(p => p.type === 'subscription').reduce((sum, p) => sum + p.amount, 0)
      },
      currencies: [...new Set(mockPayments.map(p => p.currency))],
      unusualPatterns: detectUnusualTransactions(mockPayments)
    }
  }, 'data-payments');
}

function detectUnusualTransactions(transactions: PaymentTransaction[]): string[] {
  const patterns: string[] = [];

  // Large transfers
  const largeTransfers = transactions.filter(t => t.type === 'transfer' && t.amount > 10000);
  largeTransfers.forEach(t => {
    patterns.push(`Large transfer detected: $${t.amount.toLocaleString()} to ${t.merchant}`);
  });

  // International transactions
  const international = transactions.filter(t => t.currency !== 'USD');
  if (international.length > 0) {
    patterns.push(`${international.length} international transaction(s) detected`);
  }

  // Privacy tool payments
  const privacyPayments = transactions.filter(t => 
    t.merchant.toLowerCase().includes('vpn') || 
    t.merchant.toLowerCase().includes('privacy')
  );
  if (privacyPayments.length > 0) {
    patterns.push('Privacy/anonymization service payments detected');
  }

  return patterns;
}

async function handleTimelineAnalysis(body: Record<string, unknown>): Promise<Response> {
  const { caseId, startDate, endDate, categories, significanceFilter } = body as {
    caseId?: string;
    startDate?: string;
    endDate?: string;
    categories?: string[];
    significanceFilter?: string[];
  };

  // Generate timeline events from all data sources
  const events: TimelineEvent[] = [];

  // Add message events
  mockMessages.forEach(msg => {
    events.push({
      id: `tl-${msg.id}`,
      timestamp: msg.timestamp,
      type: 'message',
      summary: `${msg.type.toUpperCase()}: ${msg.direction} ${msg.direction === 'incoming' ? 'from' : 'to'} ${msg.contactName}`,
      details: { message: msg, originalId: msg.id },
      source: 'messages',
      significance: msg.content.toLowerCase().includes('meeting') || msg.content.toLowerCase().includes('documents') ? 'high' : 'medium'
    });
  });

  // Add call events
  mockCalls.forEach(call => {
    events.push({
      id: `tl-${call.id}`,
      timestamp: call.timestamp,
      type: 'call',
      summary: `Call ${call.type} ${call.contactName} (${formatDuration(call.duration)})`,
      details: { call, originalId: call.id },
      source: 'calls',
      significance: call.duration > 1800 ? 'high' : 'low'
    });
  });

  // Add location events
  mockLocations.forEach(loc => {
    events.push({
      id: `tl-loc-${loc.timestamp}`,
      timestamp: loc.timestamp,
      type: 'location',
      summary: `Location: ${loc.address}`,
      details: { location: loc },
      source: 'location',
      significance: 'medium'
    });
  });

  // Sort by timestamp descending
  events.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

  // Apply filters
  let filtered = events;
  if (categories && categories.length > 0) {
    filtered = filtered.filter(e => categories.includes(e.type));
  }
  if (significanceFilter && significanceFilter.length > 0) {
    filtered = filtered.filter(e => significanceFilter.includes(e.significance));
  }

  return apiResponse({
    timeline: filtered.slice(0, 100),
    totalEvents: filtered.length,
    dateRange: {
      start: filtered[filtered.length - 1]?.timestamp,
      end: filtered[0]?.timestamp
    },
    eventTypes: {
      message: filtered.filter(e => e.type === 'message').length,
      call: filtered.filter(e => e.type === 'call').length,
      location: filtered.filter(e => e.type === 'location').length,
      photo: filtered.filter(e => e.type === 'photo').length,
      app_usage: filtered.filter(e => e.type === 'app_usage').length,
      browser: filtered.filter(e => e.type === 'browser').length,
      payment: filtered.filter(e => e.type === 'payment').length,
      notification: filtered.filter(e => e.type === 'notification').length
    },
    significanceDistribution: {
      critical: filtered.filter(e => e.significance === 'critical').length,
      high: filtered.filter(e => e.significance === 'high').length,
      medium: filtered.filter(e => e.significance === 'medium').length,
      low: filtered.filter(e => e.significance === 'low').length
    }
  }, 'analyze-timeline');
}

function handleRelationshipAnalysis(body: Record<string, unknown>): Response {
  const { caseId, minInteractions, includeOrganizations } = body as {
    caseId?: string;
    minInteractions?: number;
    includeOrganizations?: boolean;
  };

  const threshold = minInteractions || 2;

  // Build nodes from contacts
  const nodes: RelationshipNode[] = mockContacts.map(c => ({
    id: c.id,
    name: `${c.firstName} ${c.lastName}`,
    type: 'person' as const,
    weight: c.relationshipStrength,
    connections: 0,
    metadata: {
      phones: c.phones.map(p => p.number),
      emails: c.emails.map(e => e.address),
      organization: c.organization,
      lastContacted: c.lastContacted
    }
  }));

  // Build edges from communication patterns
  const edges: RelationshipEdge[] = [];

  // Message-based connections
  const messageConnections = new Map<string, number>();
  mockMessages.forEach(msg => {
    const contact = mockContacts.find(c => 
      c.phones.some(p => p.number === msg.contactNumber) ||
      c.firstName + ' ' + c.lastName === msg.contactName
    );
    if (contact) {
      messageConnections.set(contact.id, (messageConnections.get(contact.id) || 0) + 1);
    }
  });

  messageConnections.forEach((count, contactId) => {
    if (count >= threshold) {
      edges.push({
        source: 'device-owner',
        target: contactId,
        type: 'message',
        weight: count,
        interactions: count,
        lastInteraction: mockMessages.find(m => m.contactName === mockContacts.find(c => c.id === contactId)?.firstName + ' ' + mockContacts.find(c => c.id === contactId)?.lastName)?.timestamp || ''
      });
      
      const node = nodes.find(n => n.id === contactId);
      if (node) node.connections++;
    }
  });

  // Call-based connections
  const callConnections = new Map<string, number>();
  mockCalls.forEach(call => {
    const contact = mockContacts.find(c => 
      c.phones.some(p => p.number === call.phoneNumber) ||
      c.firstName + ' ' + c.lastName === call.contactName
    );
    if (contact) {
      callConnections.set(contact.id, (callConnections.get(contact.id) || 0) + 1);
    }
  });

  callConnections.forEach((count, contactId) => {
    const existingEdge = edges.find(e => e.target === contactId && e.type === 'message');
    if (existingEdge) {
      existingEdge.weight += count * 0.5;
      existingEdge.interactions += count;
    } else if (count >= threshold) {
      edges.push({
        source: 'device-owner',
        target: contactId,
        type: 'call',
        weight: count * 0.8,
        interactions: count,
        lastInteraction: mockCalls.find(c => c.phoneNumber === mockContacts.find(cont => cont.id === contactId)?.phones[0]?.number)?.timestamp || ''
      });
      
      const node = nodes.find(n => n.id === contactId);
      if (node) node.connections++;
    }
  });

  // Add device owner node
  nodes.unshift({
    id: 'device-owner',
    name: 'Device Owner',
    type: 'person',
    weight: 100,
    connections: edges.length,
    metadata: { role: 'subject' }
  });

  return apiResponse({
    graph: {
      nodes: nodes.filter(n => n.connections > 0 || n.id === 'device-owner'),
      edges: edges.sort((a, b) => b.weight - a.weight)
    },
    statistics: {
      totalNodes: nodes.length,
      totalEdges: edges.length,
      averageConnections: edges.length > 0 ? nodes.reduce((sum, n) => sum + n.connections, 0) / nodes.length : 0,
      strongestConnection: edges[0],
      clusters: identifyClusters(nodes, edges)
    },
    insights: generateRelationshipInsights(edges)
  }, 'analyze-relationships');
}

function identifyClusters(nodes: RelationshipNode[], edges: RelationshipEdge[]): Array<{ name: string; members: string[]; strength: number }> {
  // Simple clustering based on connection density
  const clusters: Array<{ name: string; members: string[]; strength: number }> = [];
  
  const highValueContacts = edges.filter(e => e.weight >= 5).map(e => e.target);
  if (highValueContacts.length > 0) {
    clusters.push({
      name: 'Inner Circle',
      members: ['device-owner', ...highValueContacts],
      strength: 0.9
    });
  }

  const mediumValueContacts = edges.filter(e => e.weight >= 2 && e.weight < 5).map(e => e.target);
  if (mediumValueContacts.length > 0) {
    clusters.push({
      name: 'Regular Contacts',
      members: mediumValueContacts,
      strength: 0.5
    });
  }

  return clusters;
}

function generateRelationshipInsights(edges: RelationshipEdge[]): string[] {
  const insights: string[] = [];

  const strongest = edges[0];
  if (strongest) {
    const targetName = strongest.target;
    insights.push(`Most frequent contact: ${targetName} with ${strongest.interactions} interactions`);
  }

  const lateNightCalls = edges.filter(e => {
    const hour = new Date(e.lastInteraction).getHours();
    return hour >= 22 || hour <= 5;
  });
  if (lateNightCalls.length > 0) {
    insights.push(`${lateNightCalls.length} contact(s) with late-night communications detected`);
  }

  const messageHeavy = edges.filter(e => e.type === 'message' && e.weight > 5);
  if (messageHeavy.length > 0) {
    insights.push(`${messageHeavy.length} contact(s) with heavy message exchange (>5 threads)`);
  }

  return insights;
}

function handleKeywordSearch(body: Record<string, unknown>): Response {
  const { query, categories, maxResults, includeContext } = body as {
    query: string;
    categories?: string[];
    maxResults?: number;
    includeContext?: boolean;
  };

  if (!query) {
    return errorResponse('Query parameter is required', 'analyze-keywords');
  }

  const results: SearchResultItem[] = [];
  const searchTerm = query.toLowerCase();

  // Search messages
  if (!categories || categories.includes('messages')) {
    mockMessages.forEach(msg => {
      if (msg.content.toLowerCase().includes(searchTerm)) {
        results.push({
          id: msg.id,
          category: 'messages',
          type: msg.type,
          context: includeContext ? msg.content : msg.content.substring(0, 100) + '...',
          timestamp: msg.timestamp,
          relevanceScore: calculateRelevance(msg.content, searchTerm),
          source: 'messages'
        });
      }
    });
  }

  // Search calls (by contact name)
  if (!categories || categories.includes('calls')) {
    mockCalls.forEach(call => {
      if (call.contactName.toLowerCase().includes(searchTerm) || call.phoneNumber.includes(searchTerm)) {
        results.push({
          id: call.id,
          category: 'calls',
          type: call.type,
          context: `Call ${call.type} with ${call.contactName}`,
          timestamp: call.timestamp,
          relevanceScore: calculateRelevance(call.contactName + ' ' + call.phoneNumber, searchTerm),
          source: 'calls'
        });
      }
    });
  }

  // Search contacts
  if (!categories || categories.includes('contacts')) {
    mockContacts.forEach(contact => {
      const searchable = `${contact.firstName} ${contact.lastName} ${contact.organization} ${contact.notes}`.toLowerCase();
      if (searchable.includes(searchTerm)) {
        results.push({
          id: contact.id,
          category: 'contacts',
          type: 'contact',
          context: includeContext ? `${contact.firstName} ${contact.lastName} - ${contact.organization}` : contact.firstName + ' ' + contact.lastName,
          timestamp: contact.lastContacted,
          relevanceScore: calculateRelevance(searchable, searchTerm),
          source: 'contacts'
        });
      }
    });
  }

  // Search browser history
  if (!categories || categories.includes('browser')) {
    mockBrowserHistory.forEach(entry => {
      if (entry.title.toLowerCase().includes(searchTerm) || entry.url.toLowerCase().includes(searchTerm)) {
        results.push({
          id: entry.id,
          category: 'browser',
          type: 'history',
          context: entry.title,
          timestamp: entry.lastVisit,
          relevanceScore: calculateRelevance(entry.title + ' ' + entry.url, searchTerm),
          source: 'browser'
        });
      }
    });
  }

  // Search apps
  if (!categories || categories.includes('apps')) {
    mockApps.forEach(app => {
      if (app.appName.toLowerCase().includes(searchTerm) || app.packageName.toLowerCase().includes(searchTerm)) {
        results.push({
          id: app.id,
          category: 'apps',
          type: 'application',
          context: `${app.appName} v${app.version}`,
          timestamp: app.lastUsed,
          relevanceScore: calculateRelevance(app.appName + ' ' + app.packageName, searchTerm),
          source: 'apps'
        });
      }
    });
  }

  // Sort by relevance score
  results.sort((a, b) => b.relevanceScore - a.relevanceScore);

  const limitedResults = results.slice(0, maxResults || 50);

  return apiResponse({
    query,
    totalMatches: results.length,
    returnedResults: limitedResults.length,
    matchesByCategory: {
      messages: results.filter(r => r.category === 'messages').length,
      calls: results.filter(r => r.category === 'calls').length,
      contacts: results.filter(r => r.category === 'contacts').length,
      browser: results.filter(r => r.category === 'browser').length,
      apps: results.filter(r => r.category === 'apps').length
    },
    results: limitedResults
  }, 'analyze-keywords');
}

function calculateRelevance(text: string, query: string): number {
  const lowerText = text.toLowerCase();
  const lowerQuery = query.toLowerCase();
  
  let score = 0;
  
  // Exact match bonus
  if (lowerText.includes(lowerQuery)) {
    score += 100;
    
    // Word boundary match bonus
    const regex = new RegExp(`\\b${lowerQuery.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'gi');
    const matches = lowerText.match(regex);
    if (matches) {
      score += matches.length * 50;
    }
  }
  
  // Partial word matches
  const words = lowerQuery.split(' ');
  words.forEach(word => {
    if (lowerText.includes(word)) {
      score += 25;
    }
  });
  
  return Math.min(score, 100);
}

function handleExportReport(url: URL): Response {
  const format = url.searchParams.get('format') || 'json'; // json, pdf, html, csv
  const caseId = url.searchParams.get('caseId');
  const sections = url.searchParams.get('sections')?.split(',') || ['summary', 'devices', 'messages', 'calls', 'contacts', 'timeline'];

  const caseData = caseId ? mockCases.find(c => c.id === caseId) || mockCases[0] : mockCases[0];

  const reportData = {
    reportId: generateId(),
    generatedAt: new Date().toISOString(),
    format,
    case: caseData,
    sections: sections.map(section => ({
      name: section,
      included: true,
      itemCounts: {
        summary: 1,
        devices: caseData?.devices.length || 0,
        messages: mockMessages.length,
        calls: mockCalls.length,
        contacts: mockContacts.length,
        photos: mockPhotos.length,
        locations: mockLocations.length,
        apps: mockApps.length,
        browser: mockBrowserHistory.length,
        payments: mockPayments.length,
        timeline: mockMessages.length + mockCalls.length + mockLocations.length
      }[section] || 0
    })),
    chainOfCustody: {
      acquiredBy: caseData?.examiner || 'Unknown',
      acquisitionDate: caseData?.createdAt,
      hashValues: caseData?.devices.map(d => d.hash) || [],
      verificationStatus: 'verified'
    },
    disclaimer: 'This report was generated by SECURITI Mobile Forensics Kit for authorized forensic investigation purposes only.'
  };

  return apiResponse(reportData, 'reports-export');
}

function handleHashVerification(body: Record<string, unknown>): Response {
  const { dataHash, algorithm, storedHash, filePath } = body as {
    dataHash?: string;
    algorithm?: 'md5' | 'sha1' | 'sha256';
    storedHash?: string;
    filePath?: string;
  };

  // Simulate hash verification
  const inputHash = dataHash || generateHash()[algorithm || 'sha256'];
  const expectedHash = storedHash || generateHash()[algorithm || 'sha256'];
  const isValid = !storedHash || inputHash === expectedHash; // If no stored hash, assume valid

  return apiResponse({
    verification: {
      algorithm: algorithm || 'sha256',
      inputHash,
      expectedHash,
      match: isValid,
      verifiedAt: new Date().toISOString(),
      filePath: filePath || 'N/A'
    },
    chainOfCustody: {
      integrityMaintained: isValid,
      lastVerification: new Date().toISOString(),
      verificationCount: Math.floor(Math.random() * 10) + 1,
      alerts: isValid ? [] : ['Hash mismatch detected - potential tampering']
    },
    recommendations: isValid ?
      ['Data integrity verified - safe to proceed with analysis'] :
      ['CRITICAL: Hash mismatch indicates potential data tampering',
       'Document this finding in chain of custody log',
       'Consider re-acquiring data from source device',
       'Notify case supervisor of integrity issue']
  }, 'hash-verify');
}

function handleListArtifacts(url: URL): Response {
  const category = url.searchParams.get('category');
  const platform = url.searchParams.get('platform'); // ios, android, all
  const importance = url.searchParams.get('importance'); // critical, high, medium, low

  let filtered = [...mockArtifacts];

  if (category) {
    filtered = filtered.filter(a => a.category.toLowerCase() === category.toLowerCase());
  }

  if (platform && platform !== 'all') {
    filtered = filtered.filter(a => 
      platform === 'ios' ? a.iosPath !== 'N/A' : a.androidPath !== 'N/A'
    );
  }

  if (importance) {
    filtered = filtered.filter(a => a.importance === importance);
  }

  return apiResponse({
    artifacts: filtered,
    total: filtered.length,
    categories: [...new Set(mockArtifacts.map(a => a.category))],
    platforms: {
      ios: mockArtifacts.filter(a => a.iosPath !== 'N/A').length,
      android: mockArtifacts.filter(a => a.androidPath !== 'N/A').length
    },
    byImportance: {
      critical: mockArtifacts.filter(a => a.importance === 'critical').length,
      high: mockArtifacts.filter(a => a.importance === 'high').length,
      medium: mockArtifacts.filter(a => a.importance === 'medium').length,
      low: mockArtifacts.filter(a => a.importance === 'low').length
    }
  }, 'artifacts-list');
}

export { server };
