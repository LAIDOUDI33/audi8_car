/**
 * Indicators of Compromise (IOC) and Security Patterns
 * Contains threat intelligence data and detection patterns
 */

import type { ThreatType, LeakSource } from '../types';

// ============================================================================
// Breach Database Simulation
// ============================================================================

/** Simulated breach database entries */
export interface BreachDatabaseEntry {
  id: string;
  name: string;
  domain: string;
  breachDate: string;
  dataClasses: string[];
  description: string;
  verified: boolean;
  compromisedRecords: number;
  isSensitive: boolean;
  isRetired: boolean;
  isSpamList: boolean;
  logoUrl?: string;
}

/** Major data breaches (simulated) */
export const BREACH_DATABASE: BreachDatabaseEntry[] = [
  {
    id: 'breach-001',
    name: 'LinkedIn',
    domain: 'linkedin.com',
    breachDate: '2021-06-22',
    dataClasses: ['Email addresses', 'Phone numbers', 'Geolocation', 'Professional data'],
    description: 'In June 2021, data from 700 million LinkedIn profiles was posted online for sale.',
    verified: true,
    compromisedRecords: 700000000,
    isSensitive: false,
    isRetired: false,
    isSpamList: false,
  },
  {
    id: 'breach-002',
    name: 'Facebook',
    domain: 'facebook.com',
    breachDate: '2021-04-03',
    dataClasses: ['Personal data', 'Phone numbers', 'Email addresses', 'FB IDs'],
    description: 'Personal data from 553 million Facebook users was leaked in April 2021.',
    verified: true,
    compromisedRecords: 553000000,
    isSensitive: true,
    isRetired: false,
    isSpamList: false,
  },
  {
    id: 'breach-003',
    name: 'Adobe',
    domain: 'adobe.com',
    breachDate: '2013-10-04',
    dataClasses: ['Email addresses', 'Password hints', 'Usernames', 'Encrypted passwords'],
    description: 'In October 2013, Adobe suffered a data breach affecting 153 million records.',
    verified: true,
    compromisedRecords: 153000000,
    isSensitive: true,
    isRetired: false,
    isSpamList: false,
  },
  {
    id: 'breach-004',
    name: 'Dropbox',
    domain: 'dropbox.com',
    breachDate: '2012-07-01',
    dataClasses: ['Email addresses', 'Password hashes'],
    description: 'In 2012, Dropbox suffered a breach that exposed 68 million accounts.',
    verified: true,
    compromisedRecords: 68000000,
    isSensitive: true,
    isRetired: false,
    isSpamList: false,
  },
  {
    id: 'breach-005',
    name: 'Yahoo',
    domain: 'yahoo.com',
    breachDate: '2013-08-01',
    dataClasses: ['Email addresses', 'Password hashes', 'Security questions'],
    description: 'All 3 billion Yahoo accounts were affected by data breaches in 2013-2014.',
    verified: true,
    compromisedRecords: 3000000000,
    isSensitive: true,
    isRetired: false,
    isSpamList: false,
  },
  {
    id: 'breach-006',
    name: 'Equifax',
    domain: 'equifax.com',
    breachDate: '2017-07-29',
    dataClasses: ['SSNs', 'Birth dates', 'Addresses', 'Driver license numbers', 'Credit cards'],
    description: 'Equifax announced a massive data breach affecting 147 million people.',
    verified: true,
    compromisedRecords: 147000000,
    isSensitive: true,
    isRetired: false,
    isSpamList: false,
  },
  {
    id: 'breach-007',
    name: ' Marriott Hotels',
    domain: 'marriott.com',
    breachDate: '2018-09-08',
    dataClasses: ['Names', 'Passport numbers', 'Email addresses', 'Room preferences'],
    description: 'Marriott Starwood guest database breach affected 500 million customers.',
    verified: true,
    compromisedRecords: 500000000,
    isSensitive: true,
    isRetired: false,
    isSpamList: false,
  },
  {
    id: 'breach-008',
    name: 'Collection #1-5',
    domain: 'multiple',
    breachDate: '2019-01-17',
    dataClasses: ['Email addresses', 'Passwords', 'Multiple data types'],
    description: 'Massive collection of aggregated breaches containing billions of records.',
    verified: true,
    compromisedRecords: 2500000000,
    isSensitive: true,
    isRetired: false,
    isSpamList: true,
  },
  {
    id: 'breach-009',
    name: 'Twitter',
    domain: 'twitter.com',
    breachDate: '2022-07-15',
    dataClasses: ['Email addresses', 'Phone numbers'],
    description: 'Twitter confirmed that 5.4 million account profiles were obtained through an API vulnerability.',
    verified: true,
    compromisedRecords: 5400000,
    isSensitive: false,
    isRetired: false,
    isSpamList: false,
  },
  {
    id: 'breach-010',
    name: 'WhatsApp',
    domain: 'whatsapp.com',
    breachDate: '2019-11-01',
    dataClasses: ['Phone numbers'],
    description: 'Database of 400 million WhatsApp user phone numbers was put up for sale.',
    verified: true,
    compromisedRecords: 400000000,
    isSensitive: false,
    isRetired: false,
    isSpamList: false,
  },
];

// ============================================================================
// Dark Web Marketplace Data (Simulated)
// ============================================================================

/** Dark web marketplace listing types */
export interface MarketplaceData {
  marketplaces: Array<{
    name: string;
    type: string;
    description: string;
    active: boolean;
  }>;
  trendingCategories: Array<{
    category: string;
    priceRange: string;
    demand: 'high' | 'medium' | 'low';
  }>;
}

export const DARK_WEB_DATA: MarketplaceData = {
  marketplaces: [
    { name: 'AlphaBay Successor', type: 'General Market', description: 'Multi-category marketplace', active: true },
    { name: 'DarkFox Market', type: 'General Market', description: 'Drugs and digital goods', active: true },
    { name: 'Empire Replacement', type: 'General Market', description: 'Various illegal goods', active: false },
    { name: 'White House Market', type: 'General Market', description: 'Monero-only marketplace', active: false },
    { name: 'ToRReZ Market', type: 'General Market', description: 'Drugs and fraud items', active: false },
  ],
  trendingCategories: [
    { category: 'Corporate Credentials', priceRange: '$5-$50 per account', demand: 'high' },
    { category: 'Financial Data', priceRange: '$10-$100 per record', demand: 'high' },
    { category: 'Email Databases', priceRange: '$50-$5000 per list', demand: 'medium' },
    { category: 'Malware/Ransomware', priceRange: '$100-$2000', demand: 'high' },
    { category: 'Access Exploits', priceRange: '$500-$50000', demand: 'medium' },
    { category: 'DDoS Services', priceRange: '$20-$200/month', demand: 'medium' },
  ],
};

// ============================================================================
// Threat Actor Profiles (Simulated)
// ============================================================================

export interface ThreatActorProfile {
  id: string;
  name: string;
  aliases: string[];
  origin: string;
  motivation: string;
  targetSectors: string[];
  techniques: string[];
  lastActive: string;
  threatLevel: 'APT' | 'criminal' | 'hacktivist' | 'script_kiddie';
}

export const THREAT_ACTORS: ThreatActorProfile[] = [
  {
    id: 'apt-001',
    name: 'APT29 (Cozy Bear)',
    aliases: ['Cozy Bear', 'The Dukes', 'Office Monkeys'],
    origin: 'Russia',
    motivation: 'Espionage',
    targetSectors: ['Government', 'Think Tanks', 'Energy'],
    techniques: ['Spear phishing', 'Credential harvesting', 'Living-off-land'],
    lastActive: '2024-01-15',
    threatLevel: 'APT',
  },
  {
    id: 'apt-002',
    name: 'APT28 (Fancy Bear)',
    aliases: ['Fancy Bear', 'Sofacy', 'Strontium'],
    origin: 'Russia',
    motivation: 'Espionage, Sabotage',
    targetSectors: ['Government', 'Military', 'Media'],
    techniques: ['Zero-day exploits', 'Watering hole attacks', 'Credential theft'],
    lastActive: '2024-02-20',
    threatLevel: 'APT',
  },
  {
    id: 'crim-001',
    name: 'Conti Group',
    aliases: ['Conti', 'TrickBot operators'],
    origin: 'Russia/CIS',
    motivation: 'Financial gain',
    targetSectors: ['Healthcare', 'Education', 'Manufacturing'],
    techniques: ['Ransomware', 'Double extortion', 'Initial access brokers'],
    lastActive: '2022-05-31',
    threatLevel: 'criminal',
  },
  {
    id: 'crim-002',
    name: 'Lapsus$',
    aliases: ['DEV-0537', 'White Lynx'],
    origin: 'Global (UK/Brazil)',
    motivation: 'Financial gain, Notoriety',
    targetSectors: ['Technology', 'Telecommunications', 'Finance'],
    techniques: ['SIM swapping', 'Social engineering', 'Data extortion'],
    lastActive: '2023-03-30',
    threatLevel: 'criminal',
  },
];

// ============================================================================
// IP Reputation Data (Simulated)
// ============================================================================

/** VPN/Proxy/Hosting provider IP ranges (simplified) */
export const VPN_PROXY_INDICATORS: {
  asns: string[];
  organizations: string[];
  ipPatterns: RegExp[];
} = {
  asns: [
    'AS13335', // Cloudflare
    'AS9009',  // M247
    'AS134529', // DigitalOcean
    'AS14061', // DigitalOcean
    'AS20473', // The Constant Company (Vultr)
    AS6185.toString(), // Fox Networks (T-Mobile)
    AS5384.toString(), // SoftBank
  ],
  organizations: [
    'VPS Hosting',
    'Cloud Computing',
    'VPN Provider',
    'Proxy Service',
    'Data Center',
    'Web Hosting',
    'Colocation',
  ],
  ipPatterns: [],
};

/** Tor exit node indicators */
export const TOR_INDICATORS: {
  defaultPorts: number[];
  characteristics: string[];
} = {
  defaultPorts: [9001, 9030, 9050, 9051],
  characteristics: [
    'Tor exit node',
    'Tor relay',
    'Onion router',
  ],
};

// ============================================================================
// Data Leak Source Configuration
// ============================================================================

/** Configured leak sources for searching */
export const LEAK_SOURCES: Array<{
  source: LeakSource;
  name: string;
  enabled: boolean;
  searchUrl?: string;
  description: string;
}> = [
  { source: 'pastebin', name: 'Pastebin', enabled: true, description: 'Public paste sites' },
  { source: 'github', name: 'GitHub', enabled: true, description: 'Committed secrets in repos' },
  { source: 'gitlab', name: 'GitLab', enabled: true, description: 'Committed secrets in repos' },
  { source: 'dark_web', name: 'Dark Web Markets', enabled: true, description: 'Dark web forums/markets' },
  { source: 'telegram', name: 'Telegram Channels', enabled: true, description: 'Leak channels' },
  { source: 'discord', name: 'Discord Servers', enabled: true, description: 'Leak servers' },
  { source: 'forums', name: 'Hacking Forums', enabled: true, description: 'Underground forums' },
  { source: 'breach_database', name: 'Breach Databases', enabled: true, description: 'Known breach databases' },
];

// ============================================================================
// Document Type Signatures
// ============================================================================

/** File signatures for document identification */
export const FILE_SIGNATURES: Array<{
  magicBytes: number[];
  mimeType: string;
  extension: string;
  description: string;
}> = [
  { magicBytes: [0x25, 0x50, 0x44, 0x46], mimeType: 'application/pdf', extension: '.pdf', description: 'PDF Document' },
  { magicBytes: [0xD0, 0xCF, 0x11, 0xE0], mimeType: 'application/msword', extension: '.doc', description: 'MS Office Document' },
  { magicBytes: [0x50, 0x4B, 0x03, 0x04], mimeType: 'application/vnd.openxmlformats-officedocument', extension: '.docx', description: 'MS Office Open XML' },
  { magicBytes: [0xFF, 0xD8, 0xFF], mimeType: 'image/jpeg', extension: '.jpg', description: 'JPEG Image' },
  { magicBytes: [0x89, 0x50, 0x4E, 0x47], mimeType: 'image/png', extension: '.png', description: 'PNG Image' },
  { magicBytes: [0x47, 0x49, 0x46, 0x38], mimeType: 'image/gif', extension: '.gif', description: 'GIF Image' },
  { magicBytes: [0x49, 0x49, 0x2A, 0x00], mimeType: 'image/tiff', extension: '.tif', description: 'TIFF Image' },
  { magicBytes: [0x42, 0x4D], mimeType: 'image/bmp', extension: '.bmp', description: 'Bitmap Image' },
];

// ============================================================================
// ASN Database (Sample Entries)
// ============================================================================

/** Sample ASN information for common networks */
export const ASN_DATABASE: Array<{
  asn: string;
  name: string;
  description: string;
  country: string;
  allocated: string;
  registry: string;
  type: string;
  netblocks: Array<{ cidr: string; size: number; type: 'ipv4' | 'ipv6' }>;
}> = [
  {
    asn: 'AS15169',
    name: 'Google LLC',
    description: 'Google Cloud Platform, Search, YouTube',
    country: 'US',
    allocated: '2007-12-27',
    registry: 'arin',
    type: 'Content',
    netblocks: [
      { cidr: '8.8.8.0/24', size: 256, type: 'ipv4' },
      { cidr: '8.8.4.0/24', size: 256, type: 'ipv4' },
      { cidr: '172.217.0.0/16', size: 65536, type: 'ipv4' },
    ],
  },
  {
    asn: 'AS16509',
    name: 'Amazon.com, Inc.',
    description: 'AWS Cloud Infrastructure',
    country: 'US',
    allocated: '2010-06-18',
    registry: 'arin',
    type: 'Host',
    netblocks: [
      { cidr: '54.0.0.0/8', size: 16777216, type: 'ipv4' },
      { cidr: '52.0.0.0/8', size: 16777216, type: 'ipv4' },
      { cidr: '18.0.0.0/8', size: 16777216, type: 'ipv4' },
    ],
  },
  {
    asn: 'AS13335',
    name: 'Cloudflare, Inc.',
    description: 'CDN, DNS, Security Services',
    country: 'US',
    allocated: '2010-07-14',
    registry: 'arin',
    type: 'CDN',
    netblocks: [
      { cidr: '104.16.0.0/12', size: 1048576, type: 'ipv4' },
      { cidr: '172.64.0.0/13', size: 524288, type: 'ipv4' },
      { cidr: '1.1.1.0/24', size: 256, type: 'ipv4' },
    ],
  },
  {
    asn: 'AS8075',
    name: 'Microsoft Corporation',
    description: 'Azure Cloud, Microsoft 365',
    country: 'US',
    allocated: '2007-12-13',
    registry: 'arin',
    type: 'Host',
    netblocks: [
      { cidr: '20.0.0.0/8', size: 16777216, type: 'ipv4' },
      { cidr: '13.0.0.0/8', size: 16777216, type: 'ipv4' },
    ],
  },
  {
    asn: 'AS32934',
    name: 'Meta Platforms, Inc.',
    description: 'Facebook, Instagram, WhatsApp',
    country: 'US',
    allocated: '2009-08-31',
    registry: 'arin',
    type: 'Content',
    netblocks: [
      { cidr: '157.240.0.0/16', size: 65536, type: 'ipv4' },
      { cidr: '179.60.192.0/20', size: 4096, type: 'ipv4' },
      { cidr: '31.13.0.0/16', size: 65536, type: 'ipv4' },
    ],
  },
  {
    asn: 'AS13348',
    name: 'DNS-Footprint Pty Ltd',
    description: 'Internal Use / Private Network',
    country: 'AU',
    allocated: '2020-01-01',
    registry: 'apnic',
    type: 'Business',
    netblocks: [
      { cidr: '203.0.113.0/24', size: 256, type: 'ipv4' },
    ],
  },
];

// ============================================================================
// Country Code Reference
// ============================================================================

/** ISO 3166-1 country codes with additional data */
export const COUNTRY_CODES: Record<string, {
  name: string;
  continent: string;
  region: string;
  tld: string;
  callingCode: string;
}> = {
  US: { name: 'United States', continent: 'North America', region: 'Americas', tld: '.us', callingCode: '+1' },
  GB: { name: 'United Kingdom', continent: 'Europe', region: 'Europe', tld: '.uk', callingCode: '+44' },
  CA: { name: 'Canada', continent: 'North America', region: 'Americas', tld: '.ca', callingCode: '+1' },
  AU: { name: 'Australia', continent: 'Oceania', region: 'Oceania', tld: '.au', callingCode: '+61' },
  DE: { name: 'Germany', continent: 'Europe', region: 'Europe', tld: '.de', callingCode: '+49' },
  FR: { name: 'France', continent: 'Europe', region: 'Europe', tld: '.fr', callingCode: '+33' },
  JP: { name: 'Japan', continent: 'Asia', region: 'Asia', tld: '.jp', callingCode: '+81' },
  CN: { name: 'China', continent: 'Asia', region: 'Asia', tld: '.cn', callingCode: '+86' },
  IN: { name: 'India', continent: 'Asia', region: 'Asia', tld: '.in', callingCode: '+91' },
  BR: { name: 'Brazil', continent: 'South America', region: 'Americas', tld: '.br', callingCode: '+55' },
  RU: { name: 'Russia', continent: 'Europe', region: 'Eurasia', tld: '.ru', callingCode: '+7' },
  NL: { name: 'Netherlands', continent: 'Europe', region: 'Europe', tld: '.nl', callingCode: '+31' },
  SG: { name: 'Singapore', continent: 'Asia', region: 'Asia', tld: '.sg', callingCode: '+65' },
  CH: { name: 'Switzerland', continent: 'Europe', region: 'Europe', tld: '.ch', callingCode: '+41' },
  ES: { name: 'Spain', continent: 'Europe', region: 'Europe', tld: '.es', callingCode: '+34' },
  IT: { name: 'Italy', continent: 'Europe', region: 'Europe', tld: '.it', callingCode: '+39' },
  KR: { name: 'South Korea', continent: 'Asia', region: 'Asia', tld: '.kr', callingCode: '+82' },
  MX: { name: 'Mexico', continent: 'North America', region: 'Americas', tld: '.mx', callingCode: '+52' },
  SE: { name: 'Sweden', continent: 'Europe', region: 'Europe', tld: '.se', callingCode: '+46' },
};
