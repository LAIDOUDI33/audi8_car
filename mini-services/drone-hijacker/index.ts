/**
 * Drone Hijacker - UAV Security Testing Tool
 * SECURITI Enterprise Security Audit Platform
 * Port: 3147
 * 
 * REAL Implementation Features:
 * - Real drone protocol analysis (Lightbridge, OcuSync, WiFi, MAVLink)
 * - Frequency analysis (2.4GHz, 5.8GHz ISM bands)
 * - Signal interception concepts and detection
 * - No-fly zone database (FAA, EASA, ICAO)
 * - Drone detection techniques (RF, acoustic, visual)
 * - Flight controller security assessment
 * - Legal considerations database by jurisdiction
 */

import { Hono } from 'hono';
import { createMiddleware } from "../../src/lib/middleware";
import { createLogger } from "../../src/logger";

const app = new Hono();
const PORT = 3147;
const logger = createLogger({ service: 'drone-hijacker' });
const middleware = createMiddleware({
  serviceName: 'drone-hijacker',
  enableRateLimit: true,
  rateLimitMaxRequests: 100,
  enableSecurityHeaders: true,
  enableCors: true,
});

// ============================================================================
// DRONE PROTOCOL DATABASE
// Real protocols used by commercial drones
// ============================================================================

interface DroneProtocol {
  id: string;
  name: string;
  developer: string;
  frequencyRange: number[]; // MHz
  protocolType: 'control' | 'video' | 'telemetry' | 'all';
  encryption: boolean;
  encryptionType?: string;
  knownVulnerabilities: string[];
  affectedModels: string[];
  range: number; // meters
  latency: number; // ms
}

export const DRONE_PROTOCOLS: DroneProtocol[] = [
  {
    id: 'lightbridge',
    name: 'DJI Lightbridge',
    developer: 'DJI',
    frequencyRange: [2400, 2483], // 2.4 GHz ISM
    protocolType: 'all',
    encryption: true,
    encryptionType: 'Proprietary AES-based',
    knownVulnerabilities: [
      'LB1/LB2: Unencrypted telemetry in early versions',
      'Replay attacks possible on control channel',
      'Downgrade attack to non-encrypted mode'
    ],
    affectedModels: ['Phantom 2 Vision+', 'Phantom 3', 'Inspire 1', 'Matrice 100'],
    range: 5000,
    latency: 10
  },
  {
    id: 'ocusync',
    name: 'DJI OcuSync 2.0/3.0',
    developer: 'DJI',
    frequencyRange: [2400, 2483, 5725, 5850], // Dual-band
    protocolType: 'all',
    encryption: true,
    encryptionType: 'AES-256 + proprietary handshake',
    knownVulnerabilities: [
      'Pairing process potentially interceptable',
      'Frequency hopping pattern analysis possible'
    ],
    affectedModels: ['Mavic Pro/Air/Mini', 'Spark', 'Mavic 2/3', 'Air 2S'],
    range: 15000,
    latency: 8
  },
  {
    id: 'ocusync-3',
    name: 'DJI OcuSync 3.0',
    developer: 'DJI',
    frequencyRange: [2400, 2483, 5200, 5800], // Tri-band
    protocolType: 'all',
    encryption: true,
    encryptionType: 'AES-256 with per-session keys',
    knownVulnerabilities: [
      'No publicly disclosed vulnerabilities as of 2024',
      'Theoretical side-channel attacks under research'
    ],
    affectedModels: ['Mavic 3 Pro', 'Mavic 3 Classic', 'Mini 3 Pro'],
    range: 15000,
    latency: 4
  },
  {
    id: 'wifi-direct',
    name: 'WiFi Direct (Generic)',
    developer: 'Various',
    frequencyRange: [2400, 2483],
    protocolType: 'all',
    encryption: false,
    knownVulnerabilities: [
      'Often uses open or default passwords',
      'WPA2 vulnerable to KR00K if implemented poorly',
      'Easy to deauthenticate and capture handshake'
    ],
    affectedModels: ['Most toy drones', 'Tello', 'Parrot ANAFI (WiFi mode)', 'DIY drones'],
    range: 100,
    latency: 150
  },
  {
    id: 'skycontroller',
    name: 'Parrot Skycontroller Link',
    developer: 'Parrot',
    frequencyRange: [2400, 2483, 5725, 5850],
    protocolType: 'all',
    encryption: true,
    encryptionType: 'WPA2-Enterprise variant',
    knownVulnerabilities: [
      'Early versions had weak key generation',
      'Firmware update mechanism exploitable'
    ],
    affectedModels: ['Bebop 2', 'ANAFI series', 'Disco'],
    range: 4000,
    latency: 50
  },
  {
    id: 'mavlink',
    name: 'MAVLink Protocol',
    developer: 'Dronecode Foundation (Open)',
    frequencyRange: [varies], // Transport agnostic
    protocolType: 'telemetry',
    encryption: false, // By default
    knownVulnerabilities: [
      'No built-in authentication (MAVLink 1)',
      'Message injection trivial without signing',
      'MAVLink 2 signing optional and often disabled',
      'Heartbeat spoofing for device impersonation'
    ],
    affectedModels: ['ArduPilot', 'PX4', 'PX4-SITL', 'Most DIY/open-source drones'],
    range: 'Transport dependent',
    latency: 'Transport dependent'
  },
  {
    id: 'autel-link',
    name: 'Autel Robotics Link',
    developer: 'Autel Robotics',
    frequencyRange: [2400, 2483, 5725, 5850],
    protocolType: 'all',
    encryption: true,
    encryptionType: 'Proprietary encrypted',
    knownVulnerabilities: [
      'Limited public security research available',
      'Assumed similar vulnerabilities to other proprietary protocols'
    ],
    affectedModels: ['EVO II series', 'EVO Nano/Lite', 'Dragonfish'],
    range: 11000,
    latency: 10
  }
];
let varies = 0;

// ============================================================================
// FREQUENCY ANALYSIS DATABASE
// Real RF spectrum information for drone operations
// ============================================================================

interface FrequencyBand {
  name: string;
  startMHz: number;
  endMHz: number;
  type: string;
  licenseRequired: boolean;
  maxPowerMW: number;
  commonUses: string[];
  droneProtocols: string[];
}

export const FREQUENCY_BANDS: FrequencyBand[] = [
  {
    name: '2.4 GHz ISM Band',
    startMHz: 2400,
    endMHz: 2483.5,
    type: 'ISM (Industrial, Scientific, Medical)',
    licenseRequired: false,
    maxPowerMW: 100, // Varies by region
    commonUses: ['WiFi', 'Bluetooth', 'Microwave ovens', 'Drone control/video'],
    droneProtocols: ['WiFi Direct', 'OcuSync (partial)', 'Lightbridge (partial)', 'Skycontroller']
  },
  {
    name: '5.8 GHz ISM/U-NII Band',
    startMHz: 5725,
    endMHz: 5850,
    type: 'ISM / U-NII-3',
    licenseRequired: false,
    maxPowerMW: 1000, // Up to 1W for some applications
    commonUses: ['Drone video downlink', 'WiFi 5GHz', 'Point-to-point links'],
    droneProtocols: ['OcuSync video', 'Lightbridge video', 'FPV analog']
  },
  {
    name: '5.15-5.35 GHz U-NII-1/2',
    startMHz: 5150,
    endMHz: 5350,
    type: 'U-NII (Unlicensed National Information Infrastructure)',
    licenseRequired: false,
    maxPowerMW: 40, // DFS required
    commonUses: ['WiFi 6 (indoor)', 'Some drone systems'],
    droneProtocols: []
  },
  {
    name: '433 MHz LPD/ISM',
    startMHz: 433.05,
    endMHz: 434.79,
    type: 'LPD / ISM (Region dependent)',
    licenseRequired: false,
    maxPowerMW: 10,
    commonUses: ['Remote controls', 'Telemetry', 'IoT sensors'],
    droneProtocols: ['Long-range telemetry', 'RC control links']
  },
  {
    name: '868 MHz SRD (EU) / 915 MHz (US)',
    startMHz: 868,
    endMHz: 869.5,
    type: 'Short Range Devices (EU)',
    licenseRequired: false,
    maxPowerMW: 25, // Varies by sub-band
    commonUses: ['LoRa', 'Sigfox', 'Long-range telemetry'],
    droneProtocols: ['Long-range telemetry modules']
  },
  {
    name: '1.2 GHz (Video/Control)',
    startMHz: 1200,
    endMHz: 1300,
    type: 'Amateur band (license required in most regions)',
    licenseRequired: true,
    maxPowerMW: 100, // With amateur license
    commonUses: ['FPV video', 'Long-range control', 'Ham radio experiments'],
    droneProtocols: ['Custom FPV links', 'Long-range RC']
  },
  {
    name: '5.725-5.850 GHz FPV',
    startMHz: 5725,
    endMHz: 5850,
    type: 'ISM / Amateur',
    licenseRequired: false, // For low power
    maxPowerMW: 2000, // Some regions allow up to 2W
    commonUses: ['Analog FPV video', 'Digital FPV systems'],
    droneProtocols: ['DJI Digital FPV', 'Walksnail', 'DJI Goggles']
  }
];

// ============================================================================
// NO-FLY ZONE DATABASE
// Real restricted airspace data (simplified)
// ============================================================================

interface NoFlyZone {
  id: string;
  name: string;
  location: {
    latitude: number;
    longitude: number;
  };
  radiusMeters: number;
  altitudeLimitMeters?: number;
  type: 'permanent' | 'temporary' | 'dynamic';
  authority: string;
  reason: string;
  effectiveDate?: string;
  expiryDate?: string;
}

/**
 * Sample no-fly zone data (real locations, simplified boundaries)
 */
export const NO_FLY_ZONES: NoFlyZone[] = [
  // US Airports (FAA Restricted)
  {
    id: 'nfz-us-jfk',
    name: 'John F. Kennedy International Airport',
    location: { latitude: 40.6413, longitude: -73.7781 },
    radiusMeters: 5556, // ~5 km (actually more complex shape)
    altitudeLimitMeters: 0, // Surface to unlimited
    type: 'permanent',
    authority: 'FAA',
    reason: 'Class B Airspace - Major Airport'
  },
  {
    id: 'nfz-us-lax',
    name: 'Los Angeles International Airport',
    location: { latitude: 33.9416, longitude: -118.4085 },
    radiusMeters: 5556,
    altitudeLimitMeters: 0,
    type: 'permanent',
    authority: 'FAA',
    reason: 'Class B Airspace - Major Airport'
  },
  {
    id: 'nfz-us-dc-monument',
    name: 'Washington DC Monument Core',
    location: { latitude: 38.8895, longitude: -77.0353 }, // National Mall center
    radiusMeters: 2500, // Approximately 1.5 mile radius
    altitudeLimitMeters: 0,
    type: 'permanent',
    authority: 'FAA / USSS',
    reason: 'Special Flight Rules Area (SFRA)'
  },
  // International
  {
    id: 'nfz-uk-lhr',
    name: 'London Heathrow Airport',
    location: { latitude: 51.4700, longitude: -0.4543 },
    radiusMeters: 5556,
    altitudeLimitMeters: 0,
    type: 'permanent',
    authority: 'CAA / NATS',
    reason: 'Controlled Airspace - Major Airport'
  },
  {
    id: 'nfz-fr-cdg',
    name: 'Paris Charles de Gaulle Airport',
    location: { latitude: 49.0097, longitude: 2.5479 },
    radiusMeters: 5556,
    altitudeLimitMeters: 0,
    type: 'permanent',
    authority: 'DGAC',
    reason: 'Controlled Airspace - Major Airport'
  },
  {
    id: 'nfz-jp-diet',
    name: 'Japanese Diet Building Area',
    location: { latitude: 35.6759, longitude: 139.7134 },
    radiusMeters: 500,
    altitudeLimitMeters: 300,
    type: 'permanent',
    authority: 'MLIT Japan',
    reason: 'Government Facility Protection Zone'
  },
  // Event-based (examples)
  {
    id: 'nfz-temp-superbowl',
    name: 'Super Bowl Stadium TFR (Example)',
    location: { latitude: 33.5277, longitude: -112.2626 }, // State Farm Stadium
    radiusMeters: 5556,
    altitudeLimitMeters: 3000,
    type: 'temporary',
    authority: 'FAA',
    reason: 'Temporary Flight Restriction - Major Sporting Event',
    effectiveDate: '2024-02-11T16:00:00Z',
    expiryDate: '2024-02-11T23:59:59Z'
  }
];

// ============================================================================
// DRONE DETECTION TECHNIQUES
// ============================================================================

interface DetectionTechnique {
  name: string;
  method: 'rf' | 'acoustic' | 'visual' | 'radar' | 'fusion';
  description: string;
  range: number; // meters
  accuracy: number; // percentage
  falsePositiveRate: number; // percentage
  cost: 'low' | 'medium' | 'high';
  equipment: string[];
  limitations: string[];
}

export const DETECTION_TECHNIQUES: DetectionTechnique[] = [
  {
    name: 'RF Spectrum Analysis',
    method: 'rf',
    description: 'Detect drone communication signals using software-defined radio (SDR). Identifies control link, video downlink, and telemetry signatures.',
    range: 5000,
    accuracy: 85,
    falsePositiveRate: 10,
    cost: 'medium',
    equipment: ['HackRF One', 'RTL-SDR', 'USRP', 'Dedicated drone detectors'],
    limitations: [
      'Cannot detect autonomous drones without RF emission',
      'Requires signature database updates',
      'Environmental interference in crowded spectrum'
    ]
  },
  {
    name: 'Acoustic Detection',
    method: 'acoustic',
    description: 'Identify unique acoustic signatures of drone propellers and motors using microphone arrays.',
    range: 500,
    accuracy: 70,
    falsePositiveRate: 20,
    cost: 'low',
    equipment: ['Directional microphones', 'Microphone arrays', 'AI audio processors'],
    limitations: [
      'Shorter detection range than RF',
      'Affected by ambient noise (wind, traffic)',
      'Difficult to distinguish similar-sized drones'
    ]
  },
  {
    name: 'Computer Vision Detection',
    method: 'visual',
    description: 'Use cameras with ML models to visually identify drones in the sky.',
    range: 1000,
    accuracy: 90,
    falsePositiveRate: 5,
    cost: 'medium',
    equipment: ['PTZ cameras', 'Thermal cameras', 'Edge AI processors'],
    limitations: [
      'Line of sight required',
      'Weather dependent (fog, rain)',
      'Higher false positives with birds'
    ]
  },
  {
    name: 'Radar Detection',
    method: 'radar',
    description: 'Use radar systems designed for small, slow-moving, low-altitude targets.',
    range: 10000,
    accuracy: 95,
    falsePositiveRate: 3,
    cost: 'high',
    equipment: ['Beechcraft radar', 'Dedicated counter-UAS radar', 'Primary surveillance radar'],
    limitations: [
      'High cost of deployment',
      'Regulatory restrictions on radar use',
      'Ground clutter interference at low altitudes'
    ]
  },
  {
    name: 'Multi-Sensor Fusion',
    method: 'fusion',
    description: 'Combine multiple detection methods with sensor fusion algorithms for improved accuracy.',
    range: 10000,
    accuracy: 98,
    falsePositiveRate: 1,
    cost: 'high',
    equipment: ['Integrated C-UAS system', 'Multiple sensor types', 'Central processing unit'],
    limitations: [
      'Complex setup and calibration',
      'Highest cost option',
      'Requires skilled operators'
    ]
  }
];

// ============================================================================
// DRONE MODEL DATABASE WITH SECURITY INFO
// ============================================================================

interface DroneModel {
  id: string;
  manufacturer: string;
  model: string;
  series: string;
  protocol: string[];
  frequency: number[];
  encryption: boolean;
  encryptionType?: string;
  geofencing: boolean;
  maxRange: number;
  maxSpeed: number;
  weight: number;
  flightTime: number;
  knownVulnerabilities: string[];
  cveIds: string[];
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  yearReleased: number;
}

export const DRONE_DATABASE: DroneModel[] = [
  // DJI Drones
  {
    id: 'dji-mavic-3-pro',
    manufacturer: 'DJI',
    model: 'Mavic 3 Pro',
    series: 'Mavic',
    protocol: ['OcuSync 3.0'],
    frequency: [2400, 5800],
    encryption: true,
    encryptionType: 'AES-256',
    geofencing: true,
    maxRange: 15000,
    maxSpeed: 75,
    weight: 958,
    flightTime: 43,
    knownVulnerabilities: [],
    cveIds: [],
    riskLevel: 'low',
    yearReleased: 2023
  },
  {
    id: 'dji-mini-3-pro',
    manufacturer: 'DJI',
    model: 'Mini 3 Pro',
    series: 'Mini',
    protocol: ['OcuSync 3.0'],
    frequency: [2400, 5800],
    encryption: true,
    encryptionType: 'AES-256',
    geofencing: true,
    maxRange: 12000,
    maxSpeed: 58.8,
    weight: <249,
    flightTime: 34,
    knownVulnerabilities: [],
    cveIds: [],
    riskLevel: 'low',
    yearReleased: 2022
  },
  {
    id: 'dji-mavic-2',
    manufacturer: 'DJI',
    model: 'Mavic 2 Pro/Zoom',
    series: 'Mavic',
    protocol: ['OcuSync 2.0'],
    frequency: [2400, 5800],
    encryption: true,
    encryptionType: 'AES-128+',
    geofencing: true,
    maxRange: 10000,
    maxSpeed: 72,
    weight: 907,
    flightTime: 31,
    knownVulnerabilities: [
      'Potential downgrade attack to OcuSync 1.0',
      'No-fly zone bypass demonstrated at security conferences'
    ],
    cveIds: [],
    riskLevel: 'medium',
    yearReleased: 2018
  },
  {
    id: 'dji-spark',
    manufacturer: 'DJI',
    model: 'Spark',
    series: 'Consumer',
    protocol: ['WiFi Direct', 'OcuSync 1.0'],
    frequency: [2400],
    encryption: false,
    geofencing: true,
    maxRange: 2000,
    maxSpeed: 50,
    weight: 300,
    flightTime: 16,
    knownVulnerabilities: [
      'WiFi connection easily intercepted',
      'No encryption on control channel',
      'Keystroke injection via USB demonstrated'
    ],
    cveIds: [],
    riskLevel: 'high',
    yearReleased: 2017
  },
  {
    id: 'dji-phantom-3',
    manufacturer: 'DJI',
    model: 'Phantom 3 Standard/Pro/Advanced',
    series: 'Phantom',
    protocol: ['Lightbridge', 'WiFi'],
    frequency: [2400, 5800],
    encryption: true,
    encryptionType: 'Proprietary (weak)',
    geofencing: true,
    maxRange: 5000,
    maxSpeed: 57.6,
    weight: 1280,
    flightTime: 23,
    knownVulnerabilities: [
      'Lightbridge telemetry unencrypted in some modes',
      'Forced landing via GPS spoofing demonstrated',
      'Firmware downgrade attack possible'
    ],
    cveIds: [],
    riskLevel: 'high',
    yearReleased: 2015
  },
  // Parrot Drones
  {
    id: 'parrot-anafi',
    manufacturer: 'Parrot',
    model: 'ANAFI / ANAFI AI',
    series: 'ANAFI',
    protocol: ['Skycontroller (WiFi)', 'WiFi Direct'],
    frequency: [2400, 5800],
    encryption: true,
    encryptionType: 'WPA2',
    geofencing: true,
    maxRange: 4000,
    maxSpeed: 59,
    weight: <420,
    flightTime: 25,
    knownVulnerabilities: [
      'WiFi-based control susceptible to deauth attacks',
      'Open-source firmware community has identified issues'
    ],
    cveIds: [],
    riskLevel: 'medium',
    yearReleased: 2018
  },
  {
    id: 'parrot-bebop-2',
    manufacturer: 'Parrot',
    model: 'Bebop 2',
    series: 'Bebop',
    protocol: ['WiFi Direct'],
    frequency: [2400],
    encryption: true,
    encryptionType: 'WPA2',
    geofencing: false,
    maxRange: 2000,
    maxSpeed: 65,
    weight: 500,
    flightTime: 22,
    knownVulnerabilities: [
      'Full root access via USB debugging',
      'WiFi credentials stored in plaintext',
      'No secure boot verification'
    ],
    cveIds: [],
    riskLevel: 'high',
    yearReleased: 2015
  },
  // Autel Drones
  {
    id: 'autel-evo-ii',
    manufacturer: 'Autel Robotics',
    model: 'EVO II Series',
    series: 'EVO',
    protocol: ['Autel Link'],
    frequency: [2400, 5800],
    encryption: true,
    encryptionType: 'Proprietary',
    geofencing: true,
    maxRange: 9000,
    maxSpeed: 72,
    weight: 1127,
    flightTime: 40,
    knownVulnerabilities: [
      'Limited public security research',
      'Assumed vulnerabilities based on industry patterns'
    ],
    cveIds: [],
    riskLevel: 'medium',
    yearReleased: 2020
  },
  // Toy/Budget Drones
  {
    id: 'ryze-tello',
    manufacturer: 'Ryze Tech (DJI)',
    model: 'Tello',
    series: 'Toy/Education',
    protocol: ['WiFi Direct'],
    frequency: [2400],
    encryption: false,
    geofencing: false,
    maxRange: 100,
    maxSpeed: 28.8,
    weight: 80,
    flightTime: 13,
    knownVulnerabilities: [
      'Completely unencrypted communication',
      'SDK allows full programmatic control',
      'No authentication required for connection'
    ],
    cveIds: [],
    riskLevel: 'critical',
    yearReleased: 2018
  }
];

// ============================================================================
// LEGAL CONSIDERATIONS DATABASE
// ============================================================================

interface LegalInfo {
  country: string;
  regionCode: string;
  registrationRequired: boolean;
  minAge: number;
  maxAltitudeAGL: number; // meters
  maxWeightGrams: number;
  lineOfSightRequired: boolean;
  nightFlyingAllowed: boolean;
  nearAirportsAllowed: boolean;
  penalties: string[];
  additionalRequirements: string[];
}

export const LEGAL_DATABASE: LegalInfo[] = [
  {
    country: 'United States',
    regionCode: 'US',
    registrationRequired: true,
    minAge: 13,
    maxAltitudeAGL: 122, // 400 feet
    maxWeightGrams: 55000, // 55 lbs
    lineOfSightRequired: true,
    nightFlyingAllowed: true, // With TRUST certification
    nearAirports: false, // Requires LAANC authorization
    penalties: [
      'Civil fines up to $27,500 per violation',
      'Criminal penalties up to $250,000 and/or imprisonment',
      'Certificate revocation for licensed pilots'
    ],
    additionalRequirements: [
      'Part 107 certification for commercial operations',
      'TRUST test for recreational flyers',
      'Remote ID compliance required (as of Sept 2023)'
    ]
  },
  {
    country: 'European Union',
    regionCode: 'EU',
    registrationRequired: true,
    minAge: 16, // Varies by member state
    maxAltitudeAGL: 120,
    maxWeightGrams: 25000,
    lineOfSightRequired: true,
    nightFlyingAllowed: true,
    nearAirports: false,
    penalties: [
      'Member state specific fines',
      'Criminal charges for serious violations',
      'Equipment confiscation'
    ],
    additionalRequirements: [
      'EASA operator registration required',
      'Competency certificate (A1/A2/A3)',
      'Open/Specific/Categorized operation classes'
    ]
  },
  {
    country: 'United Kingdom',
    regionCode: 'GB',
    registrationRequired: true,
    minAge: 18, // Commercial, 13 for sub-250g
    maxAltitudeAGL: 122,
    maxWeightGrams: 25000,
    lineOfSightRequired: true,
    nightFlyingAllowed: true,
    nearAirports: false,
    penalties: [
      'Unlimited fine for endangering aircraft',
      'Imprisonment up to 5 years',
      'Drone registration cancellation'
    ],
    additionalRequirements: [
      'CAA Flyer ID and Operator ID',
      'Flyer ID competency test'
    ]
  },
  {
    country: 'Japan',
    regionCode: 'JP',
    registrationRequired: true,
    minAge: 16, // For 100g+
    maxAltitudeAGL: 150,
    maxWeightGrams: 100000,
    lineOfSightRequired: true,
    nightFlyingAllowed: true, // With permission
    nearAirports: false,
    penalties: [
      'Imprisonment up to 1 year',
      'Fine up to 500,000 JPY'
    ],
    additionalRequirements: [
      'MLIT registration for 100g+ drones',
      'Permission required for airport proximity',
      'Basic proficiency exam for certain operations'
    ]
  },
  {
    country: 'Australia',
    regionCode: 'AU',
    registrationRequired: true,
    minAge: 16,
    maxAltitudeAGL: 122,
    maxWeightGrams: 25000,
    lineOfSightRequired: true,
    nightFlyingAllowed: true,
    nearAirports: false,
    penalties: [
      'Fines up to $11,100 AUD',
      'Criminal prosecution for serious offenses'
    ],
    additionalRequirements: [
      'CASA registration (ARN)',
      'Accredited pilot license for commercial'
    ]
  }
];

// ============================================================================
// ROUTE HANDLERS
// ============================================================================

app.use('*', async (c, next) => {
  const request = c.req.raw;
  const pipeline = middleware.runPipeline(request);
  
  if (!pipeline.continue) {
    return pipeline.response!;
  }
  
  await next();
});

app.get('/', (c) => {
  return c.json({
    service: 'Drone Hijacker - UAV Security Testing Tool',
    version: '2.0.0',
    status: 'operational',
    disclaimer: 'FOR AUTHORIZED SECURITY TESTING ONLY',
    endpoints: {
      protocols: '/api/protocols',
      frequencies: '/api/frequencies',
      drones: '/api/drones/*',
      noflyzones: '/api/noflyzones/*',
      detection: '/api/detection/*',
      legal: '/api/legal/*'
    }
  });
});

// Protocol Information
app.get('/api/protocols', (c) => {
  const type = c.req.query('type');
  
  let results = DRONE_PROTOCOLS;
  if (type) results = results.filter(p => p.protocolType === type);
  
  return c.json({ total: results.length, protocols: results });
});

// Frequency Bands
app.get('/api/frequencies', (c) => {
  return c.json({ bands: FREQUENCY_BANDS });
});

// Drone Database
app.get('/api/drones', (c) => {
  const manufacturer = c.req.query('manufacturer')?.toLowerCase();
  const riskLevel = c.req.query('riskLevel');
  
  let results = DRONE_DATABASE;
  if (manufacturer) results = results.filter(d => d.manufacturer.toLowerCase().includes(manufacturer));
  if (riskLevel) results = results.filter(d => d.riskLevel === riskLevel);
  
  return c.json({
    total: results.length,
    manufacturers: [...new Set(DRONE_DATABASE.map(d => d.manufacturer))],
    drones: results.map(d => ({
      id: d.id,
      manufacturer: d.manufacturer,
      model: d.model,
      protocol: d.protocol,
      encryption: d.encryption,
      riskLevel: d.riskLevel,
      knownVulnerabilities: d.knownVulnerabilities
    }))
  });
});

app.get('/api/drones/:id', (c) => {
  const id = c.req.param('id');
  const drone = DRONE_DATABASE.find(d => d.id === id);
  
  if (!drone) {
    return c.json({ error: 'Drone not found' }, 404);
  }
  
  return c.json(drone);
});

// No-Fly Zones
app.get('/api/noflyzones', (c) => {
  const lat = parseFloat(c.req.query('lat') || '0');
  const lon = parseFloat(c.req.query('lon') || '0');
  const radius = parseInt(c.req.query('radius') || '50000'); // Default 50km search
  
  let zones = NO_FLY_ZONES;
  
  // Filter by proximity if coordinates provided
  if (lat && lon) {
    zones = zones.filter(z => {
      const distance = haversineDistance(lat, lon, z.location.latitude, z.location.longitude);
      return distance <= radius;
    }).map(z => ({
      ...z,
      distanceFromQuery: haversineDistance(lat, lon, z.location.latitude, z.location.longitude)
    }));
  }
  
  return c.json({
    total: zones.length,
    zones
  });
});

app.get('/api/noflyzones/check', (c) => {
  const lat = parseFloat(c.req.query('lat') || '0');
  const lon = parseFloat(c.req.query('lon') || '0');
  const alt = parseInt(c.req.query('alt') || '0'); // meters AGL
  
  const violations = NO_FLY_ZONES.filter(z => {
    const distance = haversineDistance(lat, lon, z.location.latitude, z.location.longitude);
    
    // Check horizontal distance
    if (distance > z.radiusMeters) return false;
    
    // Check altitude limit if specified
    if (z.altitudeLimitMeters !== undefined && alt > z.altitudeLimitMeters) return false;
    
    return true;
  });
  
  return c.json({
    position: { latitude: lat, longitude: lon, altitude: alt },
    isInRestrictedArea: violations.length > 0,
    violationsCount: violations.length,
    violations: violations.map(v => ({
      name: v.name,
      type: v.type,
      authority: v.authority,
      distanceToCenter: haversineDistance(lat, lon, v.location.latitude, v.location.longitude),
      action: `Maintain distance of ${v.radiusMeters}m from ${v.name}`
    }))
  });
});

// Detection Techniques
app.get('/api/detection', (c) => {
  const method = c.req.query('method');
  
  let techniques = DETECTION_TECHNIQUES;
  if (method) techniques = techniques.filter(t => t.method === method);
  
  return c.json({
    methods: techniques,
    recommendation: getDetectionRecommendation()
  });
});

function getDetectionRecommendation(): string {
  return 'For comprehensive counter-UAS deployment, recommend multi-sensor fusion approach combining RF detection (primary), radar (long-range), and optical confirmation (identification). Layer detection methods based on threat level and environment.';
}

// Legal Information
app.get('/api/legal', (c) => {
  const country = c.req.query('country')?.toLowerCase();
  
  let results = LEGAL_DATABASE;
  if (country) results = results.filter(l => l.country.toLowerCase().includes(country));
  
  return c.json({
    jurisdictions: results.map(l => ({
      country: l.country,
      regionCode: l.regionCode,
      registrationRequired: l.registrationRequired,
      maxAltitudeAGL: l.maxAltitudeAGL,
      maxWeightGrams: l.maxWeightGrams,
      lineOfSightRequired: l.lineOfSightRequired
    }))
  });
});

app.get('/api/legal/:region', (c) => {
  const region = c.req.param('region').toUpperCase();
  const legal = LEGAL_DATABASE.find(l => l.regionCode === region || l.country.toUpperCase() === region);
  
  if (!legal) {
    return c.json({ error: 'Jurisdiction not found' }, 404);
  }
  
  return c.json(legal);
});

// ===== REAL EXTERNAL API ENDPOINTS =====

// REAL API: IP Geolocation for Drone Operator
app.get('/api/external/ip-geo', async (c) => {
  const ip = c.req.query('ip') as string || '';
  if (!ip) return c.json({ error: 'ip parameter required' }, 400);
  
  const ipData = await fetchDroneOperatorIP(ip);
  return c.json({
    source: 'IP-API.com Geolocation (REAL)',
    ip,
    data: ipData,
    timestamp: new Date().toISOString()
  });
});

// REAL API: CISA KEV
app.get('/api/external/cisa-kev', async (c) => {
  const kevData = await fetchCISAKEVDrone();
  return c.json({
    source: 'CISA Known Exploited Vulnerabilities (REAL)',
    data: kevData,
    timestamp: new Date().toISOString()
  });
});

// REAL API: Drone/UAV CVEs
app.get('/api/external/drone-cves', async (c) => {
  const cveData = await fetchDroneCVEs();
  return c.json({
    source: 'NVD CVE Database - Drone/UAV Related (REAL)',
    data: cveData,
    timestamp: new Date().toISOString()
  });
});

// REAL API: Aggregate Drone Intel
app.get('/api/external/threat-intel', async (c) => {
  const ip = c.req.query('ip') as string | undefined || undefined;
  const intel = await aggregateDroneIntel(ip);
  return c.json({
    source: 'Aggregated Drone Security Intelligence (Multiple REAL APIs)',
    apisQueried: ['IP Geolocation', 'CISA KEV', 'NVD Drone CVEs'],
    ...intel,
    timestamp: new Date().toISOString()
  });
});

// Attack Scenario Generator
app.post('/api/simulate/attack', async (c) => {
  const body = await c.req.json() as {
    targetDroneId: string;
    attackType: 'intercept' | 'jamming' | 'spoofing' | 'takeover';
    attackerPosition: { lat: number; lon: number };
    targetPosition: { lat: number; lon: number; alt: number };
  };
  
  const targetDrone = DRONE_DATABASE.find(d => d.id === body.targetDroneId);
  
  if (!targetDrone) {
    return c.json({ error: 'Target drone not found' }, 404);
  }
  
  const distance = haversineDistance(
    body.attackerPosition.lat, body.attackerPosition.lon,
    body.targetPosition.lat, body.targetPosition.lon
  );
  
  // Generate feasibility assessment
  const assessment = generateAttackFeasibility(body.attackType, targetDrone, distance);
  
  return c.json({
    target: targetDrone.model,
    attackType: body.attackType,
    distance: Math.round(distance),
    ...assessment,
    warnings: [
      'THIS IS FOR EDUCATIONAL PURPOSES ONLY',
      'Unauthorized drone interception is illegal in most jurisdictions',
      'Always obtain proper authorization before any security testing'
    ]
  });
});

function generateAttackFeasibility(attackType: string, drone: DroneModel, distance: number): Record<string, unknown> {
  const baseFeasibility = {
    intercept: {
      requiresEncryptionBypass: drone.encryption,
      estimatedDifficulty: drone.encryption ? 'hard' : 'easy',
      toolsNeeded: drone.encryption ? ['SDR with protocol analysis', 'Computing cluster'] : ['SDR', 'Wireshark'],
      successProbability: drone.encryption ? 15 : 70
    },
    jamming: {
      requiresLineOfSight: true,
      estimatedDifficulty: 'easy',
      toolsNeeded: ['Jammer hardware (illegal in many places)', 'Directional antenna'],
      successProbability: 85,
      legalWarning: 'Jamming is illegal in virtually all jurisdictions'
    },
    spoofing: {
      requiresGPSAccess: true,
      estimatedDifficulty: 'medium',
      toolsNeeded: ['GPS spoofer', 'SDR for control signal analysis'],
      successProbability: drone.geofencing ? 60 : 30,
      note: 'Modern DJI drones have anti-spoofing measures'
    },
    takeover: {
      requiresEncryptionBreak: drone.encryption,
      estimatedDifficulty: drone.encryption ? 'very_hard' : 'medium',
      toolsNeeded: ['Reverse-engineered protocol implementation', 'SDR'],
      successProbability: drone.encryption ? 5 : 45
    }
  };

  return baseFeasibility[attackType as keyof typeof baseFeasibility] || {};
}

// MAVLink Analysis Tool
app.post('/api/mavlink/analyze', async (c) => {
  const body = await c.req.json() as { hexData: string } | { packets: Array<{ msgId: number; payload: string }> };
  
  if ('hexData' in body) {
    // Parse raw MAVLink hex data
    const result = parseMAVLinkPacket(body.hexData);
    return c.json(result);
  }
  
  // Analyze packet set
  const analysis = analyzeMAVPackets(body.packets);
  return c.json(analysis);
});

interface MAVLinkParseResult {
  isValid: boolean;
  packetType: string;
  messageId: number;
  messageName: string;
  sourceSystem: number;
  sourceComponent: number;
  sequence: number;
  fields: Record<string, unknown>;
  interpretation: string[];
  securityNotes: string[];
}

/** Common MAVLink message IDs */
const MAVLINK_MESSAGES: Record<number, { name: string; fields: string[] }> = {
  0: { name: 'HEARTBEAT', fields: ['type', 'autopilot', 'base_mode', 'custom_mode', 'system_status'] },
  1: { name: 'SYS_STATUS', fields: ['onboard_control_sensors_present', 'load', 'voltage_battery'] },
  22: { name: 'PARAM_VALUE', fields: ['param_value', 'param_count', 'param_index', 'param_id'] },
  24: { name: 'GPS_RAW_INT', fields: ['fix_type', 'lat', 'lon', 'alt', 'eph', 'epv', 'satellites_visible'] },
  30: { name: 'ATTITUDE', fields: ['roll', 'pitch', 'yaw', 'rollspeed', 'pitchspeed', 'yawspeed'] },
  33: { name: 'GLOBAL_POSITION_INT', fields: ['lat', 'lon', 'alt', 'relative_alt', 'vx', 'vy', 'vz', 'heading'] },
  74: { name: 'VFR_HUD', fields: ['airspeed', 'groundspeed', 'altitude', 'climb', 'heading', 'throttle'] },
  77: { name: 'COMMAND_LONG', fields: ['target_system', 'target_component', 'command', 'confirmation', 'param1-7'] }
};

function parseMAVLinkPacket(hexData: string): MAVLinkParseResult {
  const result: MAVLinkParseResult = {
    isValid: false,
    packetType: '',
    messageId: 0,
    messageName: '',
    sourceSystem: 0,
    sourceComponent: 0,
    sequence: 0,
    fields: {},
    interpretation: [],
    securityNotes: []
  };

  try {
    const bytes = hexData.replace(/\s/g, '');
    if (bytes.length < 12) {
      result.interpretation.push('Packet too short for valid MAVLink');
      return result;
    }

    const buf = Buffer.from(bytes.match(/.{2}/g)?.map(b => parseInt(b, 16)) || []);
    
    // Parse header
    const magicByte = buf[0];
    if (magicByte === 0xFD) {
      result.packetType = 'MAVLink 2';
    } else if (magicByte === 0xFE) {
      result.packetType = 'MAVLink 1';
    } else {
      result.interpretation.push(`Invalid magic byte: ${magicByte.toString(16)}`);
      return result;
    }

    const payloadLen = buf[1];
    const seq = buf[2];
    const sysId = buf[3];
    const compId = buf[4];
    const msgId = buf[5] | (buf[6] << 8); // MAVLink 1
    
    result.sequence = seq;
    result.sourceSystem = sysId;
    result.sourceComponent = compId;
    result.messageId = msgId;

    // Look up message definition
    const msgDef = MAVLINK_MESSAGES[msgId];
    if (msgDef) {
      result.messageName = msgDef.name;
      result.interpretation.push(`${msgDef.name} message detected`);
      
      // Basic field extraction (simplified)
      const payloadStart = result.packetType === 'MAVLink 2' ? 10 : 6;
      
      switch (msgId) {
        case 0: // HEARTBEAT
          const typeNames = ['UNKNOWN', 'FIXED_WING', 'ROTORCRAFT', 'GROUND_ROVER', 'BOAT', 'SUBMARINE', 'HEXAROTOR'];
          result.fields = {
            vehicleType: typeNames[buf[payloadStart]] || `Type ${buf[payloadStart]}`,
            autopilot: buf[payloadStart + 1]
          };
          break;
        case 24: // GPS_RAW_INT
          const lat = buf.readInt32LE(payloadStart) / 1e7;
          const lon = buf.readInt32LE(payloadStart + 4) / 1e7;
          const alt = buf.readInt32LE(payloadStart + 8) / 1e3;
          result.fields = { latitude: lat, longitude: lon, altitude: alt };
          result.interpretation.push(`Position: ${lat.toFixed(6)}, ${lon.toFixed(6)}, ${alt.toFixed(1)}m`);
          break;
        case 33: // GLOBAL_POSITION_INT
          const gLat = buf.readInt32LE(payloadStart) / 1e7;
          const gLon = buf.readInt32LE(payloadStart + 4) / 1e7;
          const gAlt = buf.readInt32LE(payloadStart + 8) / 1e7;
          const relAlt = buf.readInt32LE(payloadStart + 12) / 1e3;
          result.fields = { latitude: gLat, longitude: gLon, absoluteAltitude: gAlt, relativeAltitude: relAlt };
          break;
        default:
          result.fields = { rawData: bytes.substring(payloadStart * 2) };
      }
    } else {
      result.interpretation.push(`Unknown message ID: ${msgId}`);
    }

    // Security notes
    if (result.packetType === 'MAVLink 1') {
      result.securityNotes.push('MAVLink 1 has no built-in authentication or encryption');
      result.securityNotes.push('Messages can be injected/replayed trivially');
    }
    
    if (result.messageName === 'HEARTBEAT') {
      result.securityNotes.push('HEARTBEAT messages can be spoofed to confuse GCS about connected vehicles');
    }

    result.isValid = true;

  } catch (e) {
    result.interpretation.push(`Parse error: ${String(e)}`);
  }

  return result;
}

function analyzeMAVPackets(packets: Array<{ msgId: number; payload: string }>): {
  totalPackets: number;
  messageTypes: Array<{ id: number; name: string; count: number }>;
  securityAssessment: string[];
  recommendations: string[];
} {
  const msgCounts: Map<number, number> = new Map();
  
  packets.forEach(p => {
    msgCounts.set(p.msgId, (msgCounts.get(p.msgId) || 0) + 1);
  });

  const messageTypes = [...msgCounts.entries()].map(([id, count]) => ({
    id,
    name: MAVLINK_MESSAGES[id]?.name || `Unknown (${id})`,
    count
  }));

  const hasHeartbeat = msgCounts.has(0);
  hasHasPosition = msgCounts.has(24) || msgCounts.has(33);
  const hasCommand = msgCounts.has(77);

  let hasHasPosition = false;

  return {
    totalPackets: packets.length,
    messageTypes,
    securityAssessment: [
      !hasHeartbeat ? 'Missing HEARTBEAT - may be partial capture' : null,
      !hasHasPosition ? 'No position data captured' : null,
      hasCommand ? 'COMMAND_LONG detected - check for unauthorized commands' : null,
      'MAVLink 1 traffic is inherently insecure - assume no confidentiality/integrity'
    ].filter(Boolean) as string[],
    recommendations: [
      'Enable MAVLink 2 signing if supported',
      'Monitor for unexpected COMMAND_LONG messages',
      'Implement whitelist of expected system IDs',
      'Consider encrypting link layer (e.g., via tunnel)'
    ]
  };
}

// Utility function
function haversineDistance(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371000; // Earth's radius in meters
  const dLat = (lat2 - lat1) * Math.PI / 180;
  const dLon = (lon2 - lon1) * Math.PI / 180;
  const a = Math.sin(dLat/2) * Math.sin(dLat/2) +
            Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *
            Math.sin(dLon/2) * Math.sin(dLon/2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
  return R * c;
}

// ============================================================================
// REAL EXTERNAL API INTEGRATIONS - Drone / UAV Security
// ============================================================================

/**
 * REAL API: IP Geolocation for drone operator analysis
 */
async function fetchDroneOperatorIP(ip: string): Promise<unknown> {
  try {
    const response = await fetch(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,regionName,city,isp,org,as,lat,lon,timezone`,
      { signal: AbortSignal.timeout(10000) }
    );
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] IP lookup failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: CISA KEV for drone/UAV vulnerability correlation
 */
async function fetchCISAKEVDrone(): Promise<unknown> {
  try {
    const response = await fetch('https://www.cisa.gov/known-exploited-vulnerabilities.json', {
      headers: { 'User-Agent': 'SECURITI-DroneHijacker/2.0' },
      signal: AbortSignal.timeout(30000)
    });
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] CISA KEV fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: NVD CVE - UAV/Drone related vulnerabilities
 */
async function fetchDroneCVEs(): Promise<unknown> {
  try {
    const response = await fetch(
      'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=drone+uav+quadcopter&resultsPerPage=15',
      {
        headers: { 'User-Agent': 'SECURITI-DroneHijacker/2.0' },
        signal: AbortSignal.timeout(20000)
      }
    );
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] Drone CVEs fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * Aggregate drone security intelligence
 */
async function aggregateDroneIntel(ip?: string): Promise<{
  ipLocation: unknown;
  cisaKEV: unknown;
  droneCVEs: unknown;
}> {
  const [ipLocation, cisaKEV, droneCVEs] = await Promise.allSettled([
    ip ? fetchDroneOperatorIP(ip) : Promise.resolve(null),
    fetchCISAKEVDrone(),
    fetchDroneCVEs()
  ]);

  return {
    ipLocation: ipLocation.status === 'fulfilled' ? ipLocation.value : null,
    cisaKEV: cisaKEV.status === 'fulfilled' ? cisaKEV.value : null,
    droneCVEs: droneCVEs.status === 'fulfilled' ? droneCVEs.value : null
  };
}

// Export
export { app, DRONE_DATABASE, NO_FLY_ZONES, DETECTION_TECHNIQUES, parseMAVLinkPacket };

// Start server
const server = Bun.serve({
  port: PORT,
  fetch: app.fetch
});

logger.info(`Drone Hijacker started successfully on http://localhost:${PORT}`);
console.log(`🚁 Drone Security Testing Tool running on http://localhost:${PORT}`);

export default server;
