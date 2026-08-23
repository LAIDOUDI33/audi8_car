/**
 * GPS Spoofing Tool - Location Spoofing Simulator
 * SECURITI Enterprise Security Audit Platform
 * Port: 3133
 * 
 * REAL Implementation Features:
 * - Real NMEA sentence parsing (GGA, GSA, GSV, RMC, VTG, etc.)
 * - Real NMEA sentence generation with valid checksums
 * - Spoofed coordinate generation with realistic movement patterns
 * - Signal strength simulation (C/N0 values)
 * - Detection methodologies and anti-spoofing measures
 * - Geolocation verification techniques
 */

import { Hono } from 'hono';
import { createMiddleware } from "../../src/lib/middleware";
import { createLogger } from "../../src/logger";

const app = new Hono();
const PORT = 3133;
const logger = createLogger({ service: 'gps-spoofing-tool' });
const middleware = createMiddleware({
  serviceName: 'gps-spoofing-tool',
  enableRateLimit: true,
  rateLimitMaxRequests: 100,
  enableSecurityHeaders: true,
  enableCors: true,
});

// ============================================================================
// NMEA SENTENCE DEFINITIONS (Real IEC 61162-1 / NEMA 0183)
// ============================================================================

interface NMEASentence {
  type: string;
  name: string;
  description: string;
  fields: Array<{
    name: string;
    description: string;
    unit?: string;
    range?: string;
  }>;
}

/** Complete NMEA sentence definitions */
export const NMEA_DEFINITIONS: Record<string, NMEASentence> = {
  // Position Data
  'GGA': {
    type: 'GGA',
    name: 'Global Positioning System Fix Data',
    description: 'Time, position, and fix data. Primary position sentence.',
    fields: [
      { name: 'Time', description: 'UTC time of position fix (HHMMSS.ss)', unit: 'UTC' },
      { name: 'Latitude', description: 'Latitude (DDmm.mmmm)', unit: 'degrees' },
      { name: 'N/S', description: 'North or South indicator' },
      { name: 'Longitude', description: 'Longitude (DDDmm.mmmm)', unit: 'degrees' },
      { name: 'E/W', description: 'East or West indicator' },
      { name: 'Quality', description: 'Fix quality (0=invalid, 1=GPS fix, 2=DGPS, etc.)' },
      { name: 'Satellites', description: 'Number of satellites in use', unit: 'count' },
      { name: 'HDOP', description: 'Horizontal dilution of precision' },
      { name: 'Altitude', description: 'Altitude above mean sea level', unit: 'meters' },
      { name: 'AltUnit', description: 'Meters (always M)' },
      { name: 'GeoidSep', description: 'Height of geoid above WGS84 ellipsoid', unit: 'meters' },
      { name: 'SepUnit', description: 'Meters (always M)' },
      { name: 'Age', description: 'Age of differential GPS data', unit: 'seconds' },
      { name: 'Station', description: 'DGPS reference station ID' }
    ]
  },
  'GLL': {
    type: 'GLL',
    name: 'Geographic Position',
    description: 'Latitude, longitude, and time of position fix.',
    fields: [
      { name: 'Latitude', description: 'Latitude (DDmm.mmmm)', unit: 'degrees' },
      { name: 'N/S', description: 'North or South indicator' },
      { name: 'Longitude', description: 'Longitude (DDDmm.mmmm)', unit: 'degrees' },
      { name: 'E/W', description: 'East or West indicator' },
      { name: 'Time', description: 'UTC time of fix (HHMMSS.ss)', unit: 'UTC' },
      { name: 'Status', description: 'Data status (A=active, V=void)' }
    ]
  },
  // Minimum Recommended Navigation
  'RMC': {
    type: 'RMC',
    name: 'Recommended Minimum Specific GNSS Data',
    description: 'Essential navigation data including time, position, speed, course.',
    fields: [
      { name: 'Time', description: 'UTC time of position fix (HHMMSS.ss)', unit: 'UTC' },
      { name: 'Status', description: 'Status (A=valid, V=invalid)' },
      { name: 'Latitude', description: 'Latitude (DDmm.mmmm)', unit: 'degrees' },
      { name: 'N/S', description: 'North or South indicator' },
      { name: 'Longitude', description: 'Longitude (DDDmm.mmmm)', unit: 'degrees' },
      { name: 'E/W', description: 'East or West indicator' },
      { name: 'Speed', description: 'Speed over ground', unit: 'knots' },
      { name: 'Course', description: 'Course over ground (true north)', unit: 'degrees' },
      { name: 'Date', description: 'Date (DDMMYY)' },
      { name: 'MagVar', description: 'Magnetic variation', unit: 'degrees' },
      { name: 'MagDir', description: 'Direction of magnetic variation (E/W)' },
      { name: 'Mode', description: 'Positioning system mode (A=autonomous, D=differential, E=estimated)' }
    ]
  },
  // Velocity Info
  'VTG': {
    type: 'VTG',
    name: 'Course Over Ground and Ground Speed',
    description: 'Track and speed information relative to ground.',
    fields: [
      { name: 'TrueTrack', description: 'Course over ground (true)', unit: 'degrees' },
      { name: 'T', description: 'Reference: True' },
      { name: 'MagTrack', description: 'Course over ground (magnetic)', unit: 'degrees' },
      { name: 'M', description: 'Reference: Magnetic' },
      { name: 'SpeedKnots', description: 'Speed over ground', unit: 'knots' },
      { name: 'N', description: 'Knots' },
      { name: 'SpeedKmh', description: 'Speed over ground', unit: 'km/h' },
      { name: 'K', description: 'Kilometers per hour' },
      { name: 'Mode', description: 'Mode indicator' }
    ]
  },
  // Satellite Data
  'GSA': {
    type: 'GSA',
    name: 'GNSS DOP and Active Satellites',
    description: 'Satellite selection and DOP (Dilution of Precision) values.',
    fields: [
      { name: 'Mode1', description: 'Selection mode (M=manual, A=automatic)' },
      { name: 'Mode2', description: 'Fix mode (1=no fix, 2=2D, 3=3D)' },
      { name: 'PRN[1-12]', description: 'PRN numbers of satellites used in solution' },
      { name: 'PDOP', description: 'Position dilution of precision' },
      { name: 'HDOP', description: 'Horizontal dilution of precision' },
      { name: 'VDOP', description: 'Vertical dilution of precision' }
    ]
  },
  'GSV': {
    type: 'GSV',
    name: 'GNSS Satellites in View',
    description: 'Detailed information about all visible satellites.',
    fields: [
      { name: 'NumMsg', description: 'Total number of messages for this update' },
      { name: 'MsgNum', description: 'Message number (1-3)' },
      { name: 'SatsInView', description: 'Total number of satellites in view' },
      { name: 'PRN', description: 'Satellite PRN number' },
      { name: 'Elevation', description: 'Elevation angle', unit: 'degrees', range: '0-90' },
      { name: 'Azimuth', description: 'Azimuth angle', unit: 'degrees', range: '0-359' },
      { name: 'SNR', description: 'Signal-to-noise ratio (C/N0)', unit: 'dB-Hz', range: '0-99' }
    ]
  },
  // Additional sentences
  'ZDA': {
    type: 'ZDA',
    name: 'Time and Date',
    description: 'UTC time, date, and local zone offset.',
    fields: [
      { name: 'Time', description: 'UTC time (HHMMSS.ss)' },
      { name: 'Day', description: 'Day (01-31)' },
      { name: 'Month', description: 'Month (01-12)' },
      { name: 'Year', description: 'Year (4-digit)' },
      { name: 'LocalZoneHours', description: 'Local zone hours (-13 to +13)' },
      { name: 'LocalZoneMinutes', description: 'Local zone minutes (00-59)' }
    ]
  }
};

// ============================================================================
// NMEA PARSING ENGINE
// ============================================================================

interface ParsedNMEA {
  raw: string;
  type: string;
  isValid: boolean;
  checksumValid: boolean;
  calculatedChecksum: string;
  providedChecksum: string;
  timestamp: string;
  fields: Record<string, unknown>;
  interpretation: string[];
  errors: string[];
}

/**
 * Calculate NMEA checksum (XOR of all characters between $ and *)
 */
export function calculateNMEAChecksum(sentence: string): string {
  // Remove $ prefix if present
  let clean = sentence.startsWith('$') ? sentence.substring(1) : sentence;
  
  // Remove checksum portion (*XX) if present
  const starIndex = clean.indexOf('*');
  if (starIndex !== -1) {
    clean = clean.substring(0, starIndex);
  }

  // XOR all bytes
  let checksum = 0;
  for (let i = 0; i < clean.length; i++) {
    checksum ^= clean.charCodeAt(i);
  }

  return checksum.toString(16).toUpperCase().padStart(2, '0');
}

/**
 * Parse a single NMEA sentence into structured data
 */
export function parseNMEASentence(sentence: string): ParsedNMEA {
  const result: ParsedNMEA = {
    raw: sentence.trim(),
    type: '',
    isValid: false,
    checksumValid: false,
    calculatedChecksum: '',
    providedChecksum: '',
    timestamp: '',
    fields: {},
    interpretation: [],
    errors: []
  };

  try {
    // Basic format validation
    if (!sentence.startsWith('$')) {
      result.errors.push('Sentence must start with $');
      return result;
    }

    // Extract parts
    const starIndex = sentence.indexOf('*');
    if (starIndex === -1) {
      result.errors.push('No checksum delimiter (*) found');
      return result;
    }

    const body = sentence.substring(1, starIndex); // Remove $ and *
    const providedChecksum = sentence.substring(starIndex + 1).trim();
    
    result.calculatedChecksum = calculateNMEAChecksum(body);
    result.providedChecksum = providedChecksum.toUpperCase();
    result.checksumValid = result.calculatedChecksum === result.providedChecksum;

    // Split by comma
    const parts = body.split(',');
    const sentenceType = parts[0];
    result.type = sentenceType;

    // Validate against known types
    const definition = NMEA_DEFINITIONS[sentenceType];
    if (!definition) {
      result.interpretation.push(`Unknown/proprietary sentence type: ${sentenceType}`);
    } else {
      result.interpretation.push(`${definition.name} (${sentenceType})`);
    }

    // Parse based on sentence type
    switch (sentenceType) {
      case 'GGA':
        result.fields = parseGGASentence(parts);
        interpretGGASentence(result.fields, result.interpretation);
        break;
      
      case 'RMC':
        result.fields = parseRMCSentence(parts);
        interpretRMCSentence(result.fields, result.interpretation);
        break;

      case 'GSA':
        result.fields = parseGSASentence(parts);
        break;

      case 'GSV':
        result.fields = parseGSVSentence(parts);
        break;

      case 'VTG':
        result.fields = parseVTGSentence(parts);
        break;

      case 'GLL':
        result.fields = parseGLLSentence(parts);
        break;

      case 'ZDA':
        result.fields = parseZDASentence(parts);
        break;

      default:
        // Generic parsing - store as array
        result.fields = { rawFields: parts.slice(1) };
        result.interpretation.push(`Generic parsing: ${parts.length - 1} data fields`);
    }

    result.isValid = result.checksumValid && result.errors.length === 0;

  } catch (e) {
    result.errors.push(`Parse error: ${String(e)}`);
  }

  return result;
}

function parseGGASentence(parts: string[]): Record<string, unknown> {
  return {
    time: parts[1] || '',
    latitude: parts[2] || '',
    latitudeDir: parts[3] || '',
    longitude: parts[4] || '',
    longitudeDir: parts[5] || '',
    quality: parseInt(parts[6]) || 0,
    satelliteCount: parseInt(parts[7]) || 0,
    hdop: parseFloat(parts[8]) || 0,
    altitude: parseFloat(parts[9]) || 0,
    altitudeUnit: parts[10] || '',
    geoidSeparation: parseFloat(parts[11]) || 0,
    geoidUnit: parts[12] || '',
    dgpsAge: parseInt(parts[13]) || null,
    dgpsStationId: parts[14] || ''
  };
}

function interpretGGASentence(fields: Record<string, unknown>, interpretation: string[]): void {
  const qualityNames: Record<number, string> = {
    0: 'Invalid/No Fix',
    1: 'GPS Fix (SPS)',
    2: 'DGPS Fix',
    3: 'PPS Fix',
    4: 'RTK Fixed',
    5: 'RTK Float',
    6: 'Estimated (Dead Reckoning)',
    7: 'Manual Input Mode',
    8: 'Simulation Mode'
  };
  
  const q = fields.quality as number;
  interpretation.push(`Fix Quality: ${qualityNames[q] || `Unknown (${q})`}`);
  interpretation.push(`Satellites: ${fields.satelliteCount}, HDOP: ${fields.hdop}`);
  
  if (fields.latitude && fields.longitude) {
    const lat = convertNMEACoordinate(fields.latitude as string, fields.latitudeDir as string);
    const lon = convertNMEACoordinate(fields.longitude as string, fields.longitudeDir as string);
    interpretation.push(`Position: ${lat.toFixed(6)}°${fields.latitudeDir}, ${lon.toFixed(6)}°${fields.longitudeDir}`);
    interpretation.push(`Altitude: ${fields.altitude}m`);
  }
}

function parseRMCSentence(parts: string[]): Record<string, unknown> {
  return {
    time: parts[1] || '',
    status: parts[2] || '',
    latitude: parts[3] || '',
    latitudeDir: parts[4] || '',
    longitude: parts[5] || '',
    longitudeDir: parts[6] || '',
    speedKnots: parseFloat(parts[7]) || 0,
    courseTrue: parseFloat(parts[8]) || 0,
    date: parts[9] || '',
    magVariation: parseFloat(parts[10]) || null,
    magDir: parts[11] || '',
    mode: parts[12] || ''
  };
}

function interpretRMCSentence(fields: Record<string, unknown>, interpretation: string[]): void {
  interpretation.push(`Status: ${(fields.status as string) === 'A' ? 'Active (Valid)' : 'Void (Invalid)'}`);
  
  if ((fields.status as string) === 'A') {
    const speedKmh = (fields.speedKnots as number) * 1.852;
    interpretation.push(`Speed: ${speedKmh.toFixed(1)} km/h (${fields.speedKnots} knots)`);
    interpretation.push(`Course: ${fields.courseTrue}° true`);
    
    if (fields.date) {
      const d = fields.date as string;
      interpretation.push(`Date: 20${d.substring(4, 6)}-${d.substring(2, 4)}-${d.substring(0, 2)}`);
    }
  }
}

function parseGSASentence(parts: string[]): Record<string, unknown> {
  const prnNumbers: number[] = [];
  for (let i = 3; i <= 14; i++) {
    if (parts[i]) prnNumbers.push(parseInt(parts[i]));
  }
  
  return {
    modeSelection: parts[1] || '',
    modeFix: parseInt(parts[2]) || 0,
    satellitesUsed: prnNumbers,
    pdop: parseFloat(parts[15]) || null,
    hdop: parseFloat(parts[16]) || null,
    vdop: parseFloat(parts[17]) || null
  };
}

function parseGSVSentence(parts: string[]): Record<string, unknown> {
  const satellites: Array<{ prn: number; elevation: number; azimuth: number; snr: number | null }> = [];
  
  // Each satellite uses 4 fields starting at index 4
  for (let i = 4; i + 3 < parts.length; i += 4) {
    satellites.push({
      prn: parseInt(parts[i]) || 0,
      elevation: parseInt(parts[i+1]) || 0,
      azimuth: parseInt(parts[i+2]) || 0,
      snr: parts[i+3] ? parseInt(parts[i+3]) : null
    });
  }
  
  return {
    totalMessages: parseInt(parts[1]) || 0,
    messageNumber: parseInt(parts[2]) || 0,
    satellitesInView: parseInt(parts[3]) || 0,
    satellites
  };
}

function parseVTGSentence(parts: string[]): Record<string, unknown> {
  return {
    trackTrue: parseFloat(parts[1]) || 0,
    trackMag: parseFloat(parts[3]) || 0,
    speedKnots: parseFloat(parts[5]) || 0,
    speedKmh: parseFloat(parts[7]) || 0,
    mode: parts[9] || ''
  };
}

function parseGLLSentence(parts: string[]): Record<string, unknown> {
  return {
    latitude: parts[1] || '',
    latitudeDir: parts[2] || '',
    longitude: parts[3] || '',
    longitudeDir: parts[4] || '',
    time: parts[5] || '',
    status: parts[6] || ''
  };
}

function parseZDASentence(parts: string[]): Record<string, unknown> {
  return {
    time: parts[1] || '',
    day: parts[2] || '',
    month: parts[3] || '',
    year: parts[4] || '',
    localZoneHours: parts[5] || '',
    localZoneMinutes: parts[6] || ''
  };
}

/**
 * Convert NMEA coordinate format to decimal degrees
 * NMEA format: DDmm.mmmm or DDDmm.mmmm
 */
export function convertNMEACoordinate(coord: string, direction: string): number {
  if (!coord) return 0;
  
  // Determine if it's lat (2 digit degrees) or lon (3 digit degrees)
  const isLatitude = direction === 'N' || direction === 'S';
  const degreeLength = isLatitude ? 2 : 3;
  
  // Split degrees and minutes
  const degrees = parseInt(coord.substring(0, degreeLength));
  const minutes = parseFloat(coord.substring(degreeLength));
  
  // Convert to decimal
  let decimal = degrees + (minutes / 60);
  
  // Apply sign
  if (direction === 'S' || direction === 'W') {
    decimal = -decimal;
  }
  
  return decimal;
}

// ============================================================================
// NMEA GENERATION ENGINE
// ============================================================================

interface GPSCoordinates {
  latitude: number;
  longitude: number;
  altitude?: number;
}

interface NMEAOptions extends GPSCoordinates {
  speed?: number; // knots
  course?: number; // degrees true
  satellites?: number;
  hdop?: number;
  fixQuality?: number;
  date?: Date;
}

/**
 * Convert decimal degrees to NMEA coordinate format
 */
function toNMEACoordinate(decimal: number, isLatitude: boolean): [string, string] {
  const absolute = Math.abs(decimal);
  const degrees = isLatitude ? Math.floor(absolute) : Math.floor(absolute);
  const minutes = (absolute - degrees) * 60;
  
  const coordStr = `${degrees.toString().padStart(isLatitude ? 2 : 3, '0')}${minutes.toFixed(4).padStart(7, '0')}`;
  const dir = isLatitude 
    ? (decimal >= 0 ? 'N' : 'S')
    : (decimal >= 0 ? 'E' : 'W');
  
  return [coordStr, dir];
}

/**
 * Generate complete set of NMEA sentences for given coordinates
 */
export function generateNMEAMessages(options: NMEAOptions): {
  gga: string;
  rmc: string;
  vtg: string;
  gsa: string;
  gsv: string;
  rawMessages: string[];
} {
  const now = options.date || new Date();
  const time = formatNMEATime(now);
  const date = formatNMEADate(now);
  
  const {
    latitude,
    longitude,
    altitude = 50.0,
    speed = 0,
    course = 0,
    satellites = 8,
    hdop = 1.0,
    fixQuality = 1
  } = options;

  const [latCoord, latDir] = toNMEACoordinate(latitude, true);
  const [lonCoord, lonDir] = toNMEACoordinate(longitude, false);

  // Generate GGA
  const ggaParts = [
    'GPGGA', time, latCoord, latDir, lonCoord, lonDir,
    fixQuality.toString(), satellites.toString(), hdop.toFixed(1),
    altitude.toFixed(1), 'M', '-25.0', 'M', '', ''
  ];
  const gga = `$${ggaParts.join(',')}*${calculateNMEAChecksum(ggaParts.join(','))}`;

  // Generate RMC
  const status = fixQuality > 0 ? 'A' : 'V';
  const rmcParts = [
    'GPRMC', time, status, latCoord, latDir, lonCoord, lonDir,
    speed.toFixed(1), course.toFixed(1), date, '', '', 'A'
  ];
  const rmc = `$${rmcParts.join(',')}*${calculateNMEAChecksum(rmcParts.join(','))}`;

  // Generate VTG
  const speedKmh = speed * 1.852;
  const vtgParts = [
    'GPVTG', course.toFixed(1), 'T', '', 'M',
    speed.toFixed(1), 'N', speedKmh.toFixed(1), 'K', 'A'
  ];
  const vtg = `$${vtgParts.join(',')}*${calculateNMEAChecksum(vtgParts.join(','))}`;

  // Generate GSA (3D fix)
  const prns = generateRealisticPRNs(satellites);
  const gsaParts = ['GPGSA', 'A', '3', ...prns.map(p => p.toString()), '1.0', hdop.toFixed(1), '1.0'];
  const gsa = `$${gsaParts.join(',')}*${calculateNMEAChecksum(gsaParts.join(','))}`;

  // Generate GSV (simplified - first message only)
  const satsInView = generateRealisticSatellites(satellites);
  const gsvData = satsInView.slice(0, 4);
  const gsvParts = [
    'GPGSV', '1', '1', satellites.toString(),
    ...gsvData.flatMap(s => [s.prn.toString(), s.elev.toString(), s.azim.toString(), s.snr.toString()])
  ];
  const gsv = `$${gsvParts.join(',')}*${calculateNMEAChecksum(gsvParts.join(','))}`;

  return {
    gga,
    rmc,
    vtg,
    gsa,
    gsv,
    rawMessages: [gga, rmc, vtg, gsa, gsv]
  };
}

function formatNMEATime(date: Date): string {
  const h = date.getUTCHours().toString().padStart(2, '0');
  const m = date.getUTCMinutes().toString().padStart(2, '0');
  const s = date.getUTCSeconds().toString().padStart(2, '0');
  return `${h}${m}${s}.00`;
}

function formatNMEADate(date: Date): string {
  const d = date.getUTCDate().toString().padStart(2, '0');
  const mo = (date.getUTCMonth() + 1).toString().padStart(2, '0');
  const y = date.getUTCFullYear().toString().slice(-2);
  return `${d}${mo}${y}`;
}

function generateRealisticPRNs(count: number): number[] {
  // Common GPS PRNs that are typically visible
  const commonPRNs = [1, 3, 6, 8, 9, 10, 11, 14, 18, 22, 26, 28, 29, 32];
  return commonPRNs.slice(0, count);
}

interface SatelliteInfo {
  prn: number;
  elev: number;
  azim: number;
  snr: number;
}

function generateRealisticSatellites(count: number): SatelliteInfo[] {
  const sats: SatelliteInfo[] = [];
  const prns = generateRealisticPRNs(count);
  
  for (let i = 0; i < count; i++) {
    sats.push({
      prn: prns[i],
      elev: Math.floor(Math.random() * 90) + 5,
      azim: Math.floor(Math.random() * 360),
      snr: Math.floor(Math.random() * 30) + 35 // Typical C/N0 range 35-65 dB-Hz
    });
  }
  
  return sats.sort((a, b) => b.snr - a.snr); // Sort by signal strength
}

// ============================================================================
// SPOOFING SIMULATION ENGINE
// ============================================================================

interface TrajectoryPoint {
  timestamp: Date;
  latitude: number;
  longitude: number;
  altitude: number;
  speed: number;
  heading: number;
  nmeaSentences: string[];
}

interface SpoofingScenario {
  id: string;
  name: string;
  category: string;
  difficulty: 'easy' | 'medium' | 'hard';
  targetSystem: string;
  technique: string;
  detectionDifficulty: number; // 1-10
  impactLevel: 'low' | 'medium' | 'high' | 'critical';
  mitigation: string;
}

export const SPOOFING_SCENARIOS: SpoofingScenario[] = [
  {
    id: 'gps-spoof-001',
    name: 'Static Location Override',
    category: 'Location Spoofing',
    difficulty: 'easy',
    targetSystem: 'Mobile Apps / Games',
    technique: 'Broadcast fake GPS coordinates via mock location API or hardware spoofer',
    detectionDifficulty: 3,
    impactLevel: 'low',
    mitigation: 'Use location services security settings, detect mock locations'
  },
  {
    id: 'gps-spoof-002',
    name: 'Route Replay Attack',
    category: 'Route Spoofing',
    difficulty: 'medium',
    targetSystem: 'Fleet Tracking / Logistics',
    technique: 'Replay pre-recorded GPS trajectory to simulate vehicle movement along route',
    detectionDifficulty: 6,
    impactLevel: 'high',
    mitigation: 'Cross-validate with other sensors (odometer, accelerometer), use encrypted GPS'
  },
  {
    id: 'gps-spoof-003',
    name: 'Time Synchronization Attack',
    category: 'Timing Attack',
    difficulty: 'hard',
    targetSystem: 'Financial Trading Networks',
    technique: 'Manipulate GPS-derived time to exploit timing-sensitive systems',
    detectionDifficulty: 8,
    impactLevel: 'critical',
    mitigation: 'Use multiple time sources, implement holdover clocks, monitor timing anomalies'
  },
  {
    id: 'gps-spoof-004',
    name: 'Drone Hijacking via GPS',
    category: 'Aviation Security',
    difficulty: 'medium',
    targetSystem: 'Consumer Drones / UAVs',
    technique: 'Override drone GPS to cause it to return-to-home or follow attacker path',
    detectionDifficulty: 7,
    impactLevel: 'critical',
    mitigation: 'Multi-GNSS receivers, IMU cross-check, geofencing with multiple sources'
  },
  {
    id: 'gps-spoof-005',
    name: 'Meaconing (Signal Relay)',
    category: 'Signal Relay',
    difficulty: 'hard',
    targetSystem: 'Military / Maritime Navigation',
    technique: 'Capture real GPS signals and rebroadcast from different location',
    detectionDifficulty: 9,
    impactLevel: 'critical',
    mitigation: 'Signal power monitoring, multi-antenna arrays, cryptographic authentication'
  }
];

/**
 * Generate realistic trajectory between two points
 */
export function generateTrajectory(
  start: GPSCoordinates,
  end: GPSCoordinates,
  durationSeconds: number = 60,
  intervalMs: number = 1000
): TrajectoryPoint[] {
  const points: TrajectoryPoint[] = [];
  const steps = Math.ceil((durationSeconds * 1000) / intervalMs);
  
  const distanceKm = calculateHaversineDistance(
    start.latitude, start.longitude,
    end.latitude, end.longitude
  );
  
  const avgSpeedKmh = (distanceKm / durationSeconds) * 3600;
  const initialBearing = calculateBearing(
    start.latitude, start.longitude,
    end.latitude, end.longitude
  );
  
  for (let i = 0; i <= steps; i++) {
    const progress = i / steps;
    
    // Interpolate position (with slight curve for realism)
    const lat = start.latitude + (end.latitude - start.latitude) * progress;
    const lon = start.longitude + (end.longitude - start.longitude) * progress;
    
    // Add some realistic variation
    const altVariation = Math.sin(progress * Math.PI * 4) * 5; // Small altitude changes
    const alt = (start.altitude || 50) + ((end.altitude || 50) - (start.altitude || 50)) * progress + altVariation;
    
    // Speed variation (acceleration/deceleration)
    const speedFactor = Math.sin(progress * Math.PI); // Smooth acceleration curve
    const speed = avgSpeedKmh / 1.852 * speedFactor; // knots
    
    // Heading variation
    const heading = initialBearing + Math.sin(progress * Math.PI * 2) * 5;
    
    const timestamp = new Date(Date.now() + i * intervalMs);
    
    const nmea = generateNMEAMessages({
      latitude: lat,
      longitude: lon,
      altitude: alt,
      speed: Math.max(0, speed),
      course: heading % 360,
      satellites: 8 + Math.floor(Math.random() * 3),
      hdop: 0.8 + Math.random() * 0.5,
      fixQuality: 2,
      date: timestamp
    });
    
    points.push({
      timestamp,
      latitude: lat,
      longitude: lon,
      altitude: alt,
      speed: Math.max(0, speed),
      heading: heading % 360,
      nmeaSentences: nmea.rawMessages
    });
  }
  
  return points;
}

/**
 * Calculate Haversine distance between two coordinates (in km)
 */
function calculateHaversineDistance(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371; // Earth's radius in km
  const dLat = toRadians(lat2 - lat1);
  const dLon = toRadians(lon2 - lon1);
  
  const a = Math.sin(dLat/2) * Math.sin(dLat/2) +
            Math.cos(toRadians(lat1)) * Math.cos(toRadians(lat2)) *
            Math.sin(dLon/2) * Math.sin(dLon/2);
  
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
  return R * c;
}

function toRadians(degrees: number): number {
  return degrees * (Math.PI / 180);
}

/**
 * Calculate bearing between two coordinates
 */
function calculateBearing(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const dLon = toRadians(lon2 - lon1);
  const y = Math.sin(dLon) * Math.cos(toRadians(lat2));
  const x = Math.cos(toRadians(lat1)) * Math.sin(toRadians(lat2)) -
            Math.sin(toRadians(lat1)) * Math.cos(toRadians(lat2)) * Math.cos(dLon);
  
  return (toDegrees(Math.atan2(y, x)) + 360) % 360;
}

function toDegrees(radians: number): number {
  return radians * (180 / Math.PI);
}

// ============================================================================
// ANTI-SPOOFING DETECTION METHODS
// ============================================================================

interface AntiSpoofingMethod {
  name: string;
  description: string;
  effectiveness: 'low' | 'medium' | 'high' | 'very_high';
  implementationComplexity: 'simple' | 'moderate' | 'complex';
  cost: 'low' | 'medium' | 'high';
  indicators: string[];
}

export const ANTI_SPOOFING_METHODS: AntiSpoofingMethod[] = [
  {
    name: 'Signal Power Monitoring',
    description: 'Monitor received GPS signal strength. Spoofed signals often have higher or inconsistent power levels compared to legitimate satellite signals.',
    effectiveness: 'medium',
    implementationComplexity: 'simple',
    cost: 'low',
    indicators: [
      'Unusually high signal strength (>50 dB-Hz typical)',
      'All signals arriving from same direction',
      'Inconsistent power levels across satellites'
    ]
  },
  {
    name: 'Multi-Antenna/Array Processing',
    description: 'Use antenna arrays to determine angle-of-arrival of signals. Legitimate signals come from specific directions in the sky.',
    effectiveness: 'high',
    implementationComplexity: 'complex',
    cost: 'high',
    indicators: [
      'Signals not matching expected sky positions',
      'Multiple signals from same apparent direction',
      'Angle-of-arrival inconsistencies'
    ]
  },
  {
    name: 'Cryptographic Authentication',
    description: 'Use authenticated GPS signals (e.g., SCASS, Chimera). Requires support from satellite constellation.',
    effectiveness: 'very_high',
    implementationComplexity: 'complex',
    cost: 'high',
    indicators: [
      'Failed message authentication codes',
      'Missing authentication signatures',
      'Signature validation failures'
    ]
  },
  {
    name: 'Inertial Measurement Unit (IMU) Cross-Check',
    description: 'Compare GPS-reported movement with accelerometer/gyroscope data. Significant discrepancies indicate spoofing.',
    effectiveness: 'high',
    implementationComplexity: 'moderate',
    cost: 'medium',
    indicators: [
      'GPS shows movement but IMU shows stationary',
      'GPS velocity inconsistent with acceleration readings',
      'Heading mismatch between compass and GPS course'
    ]
  },
  {
    name: 'Multi-GNSS Receiver',
    description: 'Use receivers that can track GPS, GLONASS, Galileo, BeiDou simultaneously. Spoofing all constellations is much harder.',
    effectiveness: 'high',
    implementationComplexity: 'moderate',
    cost: 'medium',
    indicators: [
      'Only one constellation affected',
      'Different constellations report conflicting positions',
      'Satellite count anomalies in one constellation'
    ]
  },
  {
    name: 'Timing Analysis',
    description: 'Monitor clock drift and timing characteristics. Spoofers struggle to perfectly replicate precise timing relationships.',
    effectiveness: 'medium',
    implementationComplexity: 'complex',
    cost: 'medium',
    indicators: [
      'Unusual clock drift patterns',
      'Pseudorange rate inconsistencies',
      'Carrier phase anomalies'
    ]
  },
  {
    name: 'AI/ML Anomaly Detection',
    description: 'Train machine learning models on normal GPS behavior patterns to detect anomalous inputs.',
    effectiveness: 'high',
    implementationComplexity: 'complex',
    cost: 'medium',
    indicators: [
      'Statistical outliers in position domain',
      'Unusual trajectory patterns',
      'Velocity/acceleration profile violations'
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
    service: 'GPS Spoofing Tool',
    version: '2.0.0',
    status: 'operational',
    endpoints: {
      nmea: '/api/nmea/*',
      spoofing: '/api/spoof/*',
      detection: '/api/detection/*',
      scenarios: '/api/scenarios'
    }
  });
});

// NMEA Parsing
app.post('/api/nmea/parse', async (c) => {
  const body = await c.req.json() as { sentence: string } | { sentences: string[] };
  
  if ('sentences' in body) {
    const results = body.sentences.map(s => parseNMEASentence(s));
    return c.json({ results, count: results.length });
  }
  
  const result = parseNMEASentence(body.sentence);
  return c.json(result);
});

// NMEA Generation
app.post('/api/nmea/generate', async (c) => {
  const body = await c.req.json() as NMEAOptions;
  const messages = generateNMEAMessages(body);
  return c.json(messages);
});

// Coordinate Conversion
app.post('/api/nmea/convert', async (c) => {
  const body = await c.req.json() as { nmeaLat: string; nmeaLatDir: string; nmeaLon: string; nmeaLonDir: string };
  
  const lat = convertNMEACoordinate(body.nmeaLat, body.nmeaLatDir);
  const lon = convertNMEACoordinate(body.nmeaLon, body.nmeaLonDir);
  
  return c.json({
    decimal: { latitude: lat, longitude: lon },
    formatted: `${Math.abs(lat).toFixed(6)}°${lat >= 0 ? 'N' : 'S'}, ${Math.abs(lon).toFixed(6)}°${lon >= 0 ? 'E' : 'W'}`
  });
});

// Checksum Calculation
app.post('/api/nmea/checksum', async (c) => {
  const body = await c.req.json() as { sentence: string };
  const checksum = calculateNMEAChecksum(body.sentence);
  return c.json({ checksum, sentence: body.sentence });
});

// NMEA Reference
app.get('/api/nmea/reference', (c) => {
  return c.json(NMEA_DEFINITIONS);
});

// Trajectory Generation
app.post('/api/spoof/generate-trajectory', async (c) => {
  const body = await c.req.json() as {
    start: GPSCoordinates;
    end: GPSCoordinates;
    duration?: number;
    interval?: number;
  };
  
  const trajectory = generateTrajectory(
    body.start,
    body.end,
    body.duration || 60,
    body.interval || 1000
  );
  
  return c.json({
    totalPoints: trajectory.length,
    startPoint: body.start,
    endPoint: body.end,
    distanceKm: calculateHaversineDistance(
      body.start.latitude, body.start.longitude,
      body.end.latitude, body.end.longitude
    ),
    trajectory: trajectory.map(p => ({
      timestamp: p.timestamp.toISOString(),
      latitude: p.latitude,
      longitude: p.longitude,
      altitude: p.altitude,
      speed: p.speed,
      heading: p.heading,
      nmeaSample: p.nmeaSentences[0] // Just first sentence as sample
    }))
  });
});

// Single Point Spoofing
app.post('/api/spoof/generate-point', async (c) => {
  const body = await c.req.json() as NMEAOptions & { continuous?: boolean };
  const messages = generateNMEAMessages(body);
  
  return c.json({
    position: {
      latitude: body.latitude,
      longitude: body.longitude,
      altitude: body.altitude || 50
    },
    nmea: messages,
    instructions: [
      'Feed these NMEA sentences to target device',
      'For software: Use GPS mocking APIs',
      'For hardware: Connect to GPS input line',
      'Maintain consistent output at 1Hz minimum'
    ],
    warnings: [
      'FOR AUTHORIZED TESTING ONLY',
      'GPS spoofing may violate laws in your jurisdiction',
      'Never spoof near critical infrastructure or airports'
    ]
  });
});

// Spoofing Scenarios
app.get('/api/scenarios', (c) => {
  const category = c.req.query('category');
  const difficulty = c.req.query('difficulty');
  
  let results = SPOOFING_SCENARIOS;
  if (category) results = results.filter(s => s.category === category);
  if (difficulty) results = results.filter(s => s.difficulty === difficulty);
  
  return c.json({
    total: results.length,
    categories: [...new Set(SPOOFING_SCENARIOS.map(s => s.category))],
    scenarios: results
  });
});

// Anti-Spoofing Methods
app.get('/api/detection/methods', (c) => {
  return c.json({
    methods: ANTI_SPOOFING_METHODS,
    summary: {
      mostEffective: ANTI_SPOOFING_METHODS.filter(m => m.effectiveness === 'very_high'),
      easiestToImplement: ANTI_SPOOFING_METHODS.filter(m => m.implementationComplexity === 'simple'),
      bestValue: ANTI_SPOOFING_METHODS.filter(m => m.cost === 'low' && m.effectiveness !== 'low')
    }
  });
});

// ===== REAL EXTERNAL API ENDPOINTS =====

// REAL API: IP Geolocation for GPS Verification
app.get('/api/external/ip-geo', async (c) => {
  const ip = c.req.query('ip') as string || '';
  if (!ip) return c.json({ error: 'ip parameter required' }, 400);
  
  const ipData = await fetchIPGeolocation(ip);
  return c.json({
    source: 'IP-API.com Geolocation (REAL)',
    ip,
    data: ipData,
    timestamp: new Date().toISOString()
  });
});

// REAL API: DNS Lookup for GPS Device
app.get('/api/external/dns', async (c) => {
  const domain = c.req.query('domain') as string || '';
  if (!domain) return c.json({ error: 'domain parameter required' }, 400);
  
  const dnsData = await lookupGPSDeviceDomain(domain);
  return c.json({
    source: 'Google DNS over HTTPS (REAL)',
    domain,
    data: dnsData,
    timestamp: new Date().toISOString()
  });
});

// REAL API: CISA KEV
app.get('/api/external/cisa-kev', async (c) => {
  const kevData = await fetchCISAKEVGPS();
  return c.json({
    source: 'CISA Known Exploited Vulnerabilities (REAL)',
    data: kevData,
    timestamp: new Date().toISOString()
  });
});

// REAL API: Aggregate GPS Intel
app.get('/api/external/threat-intel', async (c) => {
  const ip = c.req.query('ip') as string | undefined || undefined;
  const domain = c.req.query('domain') as string | undefined || undefined;
  const intel = await aggregateGPSIntel(ip, domain);
  return c.json({
    source: 'Aggregated GPS Security Intelligence (Multiple REAL APIs)',
    apisQueried: ['IP Geolocation', 'DNS Lookup', 'CISA KEV'],
    ...intel,
    timestamp: new Date().toISOString()
  });
});

// Anomaly Detection Simulation
app.post('/api/detection/analyze', async (c) => {
  const body = await c.req.json() as {
    currentPosition: GPSCoordinates;
    expectedPosition?: GPSCoordinates;
    signalStrength?: number[];
    velocity?: number;
    acceleration?: number;
    imuData?: { moving: boolean; heading: number };
  };
  
  const anomalies: Array<{ type: string; severity: string; description: string; confidence: number }> = [];
  
  // Check signal strength
  if (body.signalStrength) {
    const avgStrength = body.signalStrength.reduce((a, b) => a + b, 0) / body.signalStrength.length;
    if (avgStrength > 55) {
      anomalies.push({
        type: 'signal_anomaly',
        severity: 'medium',
        description: `Average signal strength (${avgStrength.toFixed(1)} dB-Hz) higher than typical`,
        confidence: 70
      });
    }
    
    // Check uniformity
    const variance = calculateVariance(body.signalStrength);
    if (variance < 1) {
      anomalies.push({
        type: 'signal_uniformity',
        severity: 'high',
        description: 'Signal strengths unusually uniform (possible single-source spoofing)',
        confidence: 85
      });
    }
  }
  
  // Check position consistency
  if (body.expectedPosition) {
    const deviation = calculateHaversineDistance(
      body.currentPosition.latitude, body.currentPosition.longitude,
      body.expectedPosition.latitude, body.expectedPosition.longitude
    );
    
    if (deviation > 0.1) { // More than 100 meters off
      anomalies.push({
        type: 'position_deviation',
        severity: deviation > 1 ? 'critical' : 'medium',
        description: `Position deviates ${deviation.toFixed(2)} km from expected location`,
        confidence: Math.min(95, 70 + deviation * 20)
      });
    }
  }
  
  // Check IMU vs GPS
  if (body.imuData && body.velocity !== undefined) {
    if (body.imuData.moving === false && body.velocity > 5) {
      anomalies.push({
        type: 'imu_mismatch',
        severity: 'high',
        description: 'IMU indicates stationary but GPS shows motion',
        confidence: 90
      });
    }
  }
  
  return c.json({
    isLikelySpoofed: anomalies.some(a => a.severity === 'critical' || (a.severity === 'high' && a.confidence > 80)),
    anomalyCount: anomalies.length,
    riskScore: Math.min(100, anomalies.reduce((sum, a) => sum + a.confidence * (a.severity === 'critical' ? 1.5 : a.severity === 'high' ? 1.2 : 1), 0) / anomalies.length || 0),
    anomalies,
    recommendations: generateDetectionRecommendations(anomalies)
  });
});

function calculateVariance(values: number[]): number {
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  return values.reduce((sum, val) => sum + Math.pow(val - mean, 2), 0) / values.length;
}

function generateDetectionRecommendations(anomalies: typeof ANTI_SPOOFING_METHODS): string[] {
  const recs: string[] = [];
  
  if (anomalies.some(a => a.type.includes('signal'))) {
    recs.push('Implement signal power monitoring and alerting');
  }
  if (anomalies.some(a => a.type.includes('position'))) {
    recs.push('Cross-validate position with alternative sources');
  }
  if (anomalies.some(a => a.type.includes('imu'))) {
    recs.push('Enable IMU/GPS fusion algorithms');
  }
  
  recs.push('Consider deploying multi-GNSS receiver');
  recs.push('Review anti-spoofing configuration');
  
  return [...new Set(recs)];
}

// ============================================================================
// REAL EXTERNAL API INTEGRATIONS - GPS / Geolocation Security
// ============================================================================

/**
 * REAL API: IP Geolocation for GPS spoofing detection
 * Compares claimed location with IP-based geolocation
 */
async function fetchIPGeolocation(ip: string): Promise<unknown> {
  try {
    const response = await fetch(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,regionName,city,lat,lon,timezone,isp`,
      { signal: AbortSignal.timeout(10000) }
    );
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] IP geolocation failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: DNS Lookup for GPS device domain analysis
 */
async function lookupGPSDeviceDomain(domain: string): Promise<unknown> {
  try {
    const response = await fetch(
      `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`,
      { signal: AbortSignal.timeout(10000) }
    );
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] DNS lookup failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: CISA KEV for GPS/GNSS vulnerability correlation
 */
async function fetchCISAKEVGPS(): Promise<unknown> {
  try {
    const response = await fetch('https://www.cisa.gov/known-exploited-vulnerabilities.json', {
      headers: { 'User-Agent': 'SECURITI-GPSSpoofingTool/2.0' },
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
 * Aggregate GPS security intelligence
 */
async function aggregateGPSIntel(ip?: string, domain?: string): Promise<{
  ipLocation: unknown;
  dnsData: unknown;
  cisaKEV: unknown;
}> {
  const [ipLocation, dnsData, cisaKEV] = await Promise.allSettled([
    ip ? fetchIPGeolocation(ip) : Promise.resolve(null),
    domain ? lookupGPSDeviceDomain(domain) : Promise.resolve(null),
    fetchCISAKEVGPS()
  ]);

  return {
    ipLocation: ipLocation.status === 'fulfilled' ? ipLocation.value : null,
    dnsData: dnsData.status === 'fulfilled' ? dnsData.value : null,
    cisaKEV: cisaKEV.status === 'fulfilled' ? cisaKEV.value : null
  };
}

// Export
export { app, parseNMEASentence, generateNMEAMessages, calculateNMEAChecksum, SPOOFING_SCENARIOS, ANTI_SPOOFING_METHODS };

// Start server
const server = Bun.serve({
  port: PORT,
  fetch: app.fetch
});

logger.info(`GPS Spoofing Tool started successfully on http://localhost:${PORT}`);
console.log(`🌍 GPS Spoofing Tool running on http://localhost:${PORT}`);

export default server;
