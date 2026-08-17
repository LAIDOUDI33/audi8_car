/**
 * GPS Spoofing Tool - Location Spoofing Simulator
 * SECURITI Enterprise Security Audit Platform
 * Port: 3133
 * 
 * This tool is designed for authorized security testing and educational purposes only.
 */

import { Hono } from 'hono';
import { cors } from 'hono/cors';

const app = new Hono();
app.use('*', cors());

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface GPSCoordinates {
  latitude: number;
  longitude: number;
  altitude?: number;
}

interface NMEAOptions {
  latitude: number;
  longitude: number;
  altitude?: number;
  speed?: number;
  course?: number;
  timestamp?: Date;
  satellites?: number;
  hdop?: number;
  fixQuality?: number;
}

interface TrajectoryPoint {
  timestamp: string;
  coordinates: GPSCoordinates;
  speed: number;
  heading: number;
}

interface TrajectoryConfig {
  startLocation: GPSCoordinates;
  endLocation: GPSCoordinates;
  waypoints?: GPSCoordinates[];
  duration: number; // seconds
  speedVariation?: boolean;
  realisticAcceleration?: boolean;
}

interface AttackScenario {
  id: string;
  name: string;
  description: string;
  category: string;
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  targetSystem: string;
  technique: string;
  prerequisites: string[];
  detectionDifficulty: number; // 1-10
  impactLevel: 'low' | 'medium' | 'high' | 'critical';
  mitigation: string;
}

interface AnomalyData {
  coordinates: GPSCoordinates[];
  timestamps: string[];
  signalStrengths?: number[];
  satelliteCounts?: number[];
  speeds?: number[];
  accelerations?: number[];
}

interface VulnerabilityAssessment {
  systemType: string;
  gpsVersion: string;
  hasMultiConstellation: boolean;
  hasAntiSpoofing: boolean;
  usesEncryptedSignals: boolean;
  hasInertialBackup: boolean;
  signalMonitoringEnabled: boolean;
}

interface DetectionResult {
  isAnomalous: boolean;
  confidence: number; // 0-100
  anomalies: string[];
  riskScore: number; // 0-100
  recommendations: string[];
  detectionMethodsUsed: string[];
}

// ============================================================================
// NMEA SENTENCE GENERATION
// ============================================================================

function calculateNMEAChecksum(sentence: string): string {
  let checksum = 0;
  for (let i = 0; i < sentence.length; i++) {
    checksum ^= sentence.charCodeAt(i);
  }
  return checksum.toString(16).toUpperCase().padStart(2, '0');
}

function formatLatitude(lat: number, direction: 'N' | 'S'): string {
  const absLat = Math.abs(lat);
  const degrees = Math.floor(absLat);
  const minutes = (absLat - degrees) * 60;
  return `${degrees.toString().padStart(2, '0')}${minutes.toFixed(4).padStart(7, '0')},${direction}`;
}

function formatLongitude(lon: number, direction: 'E' | 'W'): string {
  const absLon = Math.abs(lon);
  const degrees = Math.floor(absLon);
  const minutes = (absLon - degrees) * 60;
  return `${degrees.toString().padStart(3, '0')}${minutes.toFixed(4).padStart(7, '0')},${direction}`;
}

function formatTime(date: Date): string {
  return date.toISOString().substr(11, 8).replace(/:/g, '');
}

function formatDate(date: Date): string {
  return date.toISOString().substr(0, 10).replace(/-/g, '');
}

/**
 * Generate GGA Sentence - Global Positioning System Fix Data
 */
function generateGGA(options: NMEAOptions): string {
  const time = options.timestamp ? formatTime(options.timestamp) : formatTime(new Date());
  const latDir = options.latitude >= 0 ? 'N' : 'S';
  const lonDir = options.longitude >= 0 ? 'E' : 'W';
  
  const body = `GPGGA,${time},${formatLatitude(Math.abs(options.latitude), latDir)},${formatLongitude(Math.abs(options.longitude), lonDir)},${options.fixQuality ?? 1},${options.satellites ?? 8},${options.hdop ?? 1.2},${options.altitude ?? 50.5},M,0.0,M,,`;
  const checksum = calculateNMEAChecksum(body);
  return `$${body}*${checksum}`;
}

/**
 * Generate RMC Sentence - Recommended Minimum Specific GNSS Data
 */
function generateRMC(options: NMEAOptions): string {
  const time = options.timestamp ? formatTime(options.timestamp) : formatTime(new Date());
  const date = options.timestamp ? formatDate(options.timestamp) : formatDate(new Date());
  const latDir = options.latitude >= 0 ? 'N' : 'S';
  const lonDir = options.longitude >= 0 ? 'E' : 'W';
  const speedKnots = ((options.speed ?? 0) * 1000) / 1852; // m/s to knots
  
  const body = `GPRMC,${time},A,${formatLatitude(Math.abs(options.latitude), latDir)},${formatLongitude(Math.abs(options.longitude), lonDir)},${speedKnots.toFixed(1)},${options.course ?? 0},${date},,,A`;
  const checksum = calculateNMEAChecksum(body);
  return `$${body}*${checksum}`;
}

/**
 * Generate GSA Sentence - DOP and Active Satellites
 */
function generateGSA(options: NMEAOptions): string {
  const satellites = options.satellites ?? 8;
  const prnNumbers = [1, 3, 6, 7, 9, 14, 18, 22, 25, 28, 30, 32];
  const activeSatellites = prnNumbers.slice(0, satellites).map(s => s.toString().padStart(2, '0')).join(',');
  
  const body = `GPGSA,A,3,${activeSatellites},${(options.hdop ?? 1.2).toFixed(1)},1.5,${(options.hdop ?? 1.2 * 1.2).toFixed(1)}`;
  const checksum = calculateNMEAChecksum(body);
  return `$${body}*${checksum}`;
}

/**
 * Generate GSV Sentence - Satellites in View
 */
function generateGSV(options: NMEAOptions): string[] {
  const totalSatellites = options.satellites ?? 12;
  const sentences: string[] = [];
  const numMessages = Math.ceil(totalSatellites / 4);
  
  for (let msgNum = 1; msgNum <= numMessages; msgNum++) {
    const startIdx = (msgNum - 1) * 4;
    const endIdx = Math.min(startIdx + 4, totalSatellites);
    let satData = '';
    
    for (let i = startIdx; i < endIdx; i++) {
      const prn = (i * 3 + 1) % 33;
      const elevation = Math.floor(Math.random() * 90);
      const azimuth = Math.floor(Math.random() * 360);
      const snr = 20 + Math.floor(Math.random() * 40);
      satData += `,${prn},${elevation},${azimuth},${snr}`;
    }
    
    const body = `GPGLL,${numMessages},${msgNum},${totalSatellites}${satData}`;
    const checksum = calculateNMEAChecksum(body);
    sentences.push(`$GPGSV${body.substring(5)}*${checksum}`);
  }
  
  return sentences;
}

/**
 * Generate complete NMEA stream
 */
function generateCompleteNMEAStream(options: NMEAOptions): { sentences: string[], rawStream: string } {
  const sentences: string[] = [
    generateGGA(options),
    generateRMC(options),
    generateGSA(options),
    ...generateGSV(options)
  ];
  
  return {
    sentences,
    rawStream: sentences.join('\r\n')
  };
}

// ============================================================================
// TRAJECTORY GENERATION
// ============================================================================

function calculateDistance(coord1: GPSCoordinates, coord2: GPSCoordinates): number {
  const R = 6371000; // Earth's radius in meters
  const dLat = (coord2.latitude - coord1.latitude) * Math.PI / 180;
  const dLon = (coord2.longitude - coord1.longitude) * Math.PI / 180;
  const a = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
            Math.cos(coord1.latitude * Math.PI / 180) * Math.cos(coord2.latitude * Math.PI / 180) *
            Math.sin(dLon / 2) * Math.sin(dLon / 2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return R * c;
}

function calculateBearing(coord1: GPSCoordinates, coord2: GPSCoordinates): number {
  const dLon = (coord2.longitude - coord1.longitude) * Math.PI / 180;
  const y = Math.sin(dLon) * Math.cos(coord2.latitude * Math.PI / 180);
  const x = Math.cos(coord1.latitude * Math.PI / 180) * Math.sin(coord2.latitude * Math.PI / 180) -
            Math.sin(coord1.latitude * Math.PI / 180) * Math.cos(coord2.latitude * Math.PI / 180) * Math.cos(dLon);
  return (Math.atan2(y, x) * 180 / Math.PI + 360) % 360;
}

function interpolateCoordinates(
  coord1: GPSCoordinates,
  coord2: GPSCoordinates,
  fraction: number
): GPSCoordinates {
  return {
    latitude: coord1.latitude + (coord2.latitude - coord1.latitude) * fraction,
    longitude: coord1.longitude + (coord2.longitude - coord1.longitude) * fraction,
    altitude: (coord1.altitude ?? 0) + ((coord2.altitude ?? 0) - (coord1.altitude ?? 0)) * fraction
  };
}

function generateTrajectory(config: TrajectoryConfig): TrajectoryPoint[] {
  const points: TrajectoryPoint[] = [];
  const allWaypoints: GPSCoordinates[] = [
    config.startLocation,
    ...(config.waypoints || []),
    config.endLocation
  ];
  
  const now = new Date();
  let currentTime = 0;
  const interval = 1; // 1 second intervals
  
  for (let wpIndex = 0; wpIndex < allWaypoints.length - 1; wpIndex++) {
    const from = allWaypoints[wpIndex];
    const to = allWaypoints[wpIndex + 1];
    const segmentDistance = calculateDistance(from, to);
    const segmentDuration = (segmentDistance / calculateDistance(config.startLocation, config.endLocation)) * config.duration;
    
    while (currentTime <= (wpIndex + 1) * (config.duration / (allWaypoints.length - 1))) {
      const progress = (currentTime - wpIndex * (config.duration / (allWaypoints.length - 1))) / segmentDuration;
      const clampedProgress = Math.min(1, Math.max(0, progress));
      
      // Add realistic acceleration curve
      let effectiveProgress = clampedProgress;
      if (config.realisticAcceleration) {
        // Ease-in-out for smooth acceleration/deceleration
        effectiveProgress = clampedProgress < 0.5 
          ? 2 * clampedProgress * clampedProgress 
          : 1 - Math.pow(-2 * clampedProgress + 2, 2) / 2;
      }
      
      const coords = interpolateCoordinates(from, to, effectiveProgress);
      const bearing = calculateBearing(from, to);
      
      // Speed variation simulation
      let baseSpeed = segmentDistance / segmentDuration;
      if (config.speedVariation) {
        baseSpeed *= (0.9 + Math.random() * 0.2); // ±10% variation
      }
      
      points.push({
        timestamp: new Date(now.getTime() + currentTime * 1000).toISOString(),
        coordinates: coords,
        speed: baseSpeed,
        heading: bearing + (Math.random() - 0.5) * 5 // Small heading variation
      });
      
      currentTime += interval;
    }
  }
  
  return points;
}

// ============================================================================
// ATTACK SCENARIOS LIBRARY
// ============================================================================

const attackScenarios: AttackScenario[] = [
  {
    id: "ride-sharing-manipulation",
    name: "Ride-Sharing App Manipulation",
    description: "Manipulate GPS location to affect ride-sharing pricing algorithms or fake driver locations",
    category: "Transportation Fraud",
    difficulty: "medium",
    targetSystem: "Uber/Lyft/Didi Mobile Apps",
    technique: "Software-based GPS Spoofing",
    prerequisites: ["Rooted Android device", "GPS spoofing app", "Mock location enabled"],
    detectionDifficulty: 6,
    impactLevel: "high",
    mitigation: "Implement server-side location validation using multiple data sources"
  },
  {
    id: "pokemon-go-cheats",
    name: "Pokemon GO / Gaming Location Cheats",
    description: "Fake GPS location to access region-locked content, catch rare Pokemon, or complete challenges remotely",
    category: "Gaming Exploitation",
    difficulty: "easy",
    targetSystem: "Pokemon GO / Ingress / Other AR Games",
    technique: "Mock Location API / Xposed Framework",
    prerequisites: ["GPS spoofing app", "Rooted device or developer mode"],
    detectionDifficulty: 4,
    impactLevel: "low",
    mitigation: "Server-side movement validation, teleportation detection, behavioral analysis"
  },
  {
    id: "fleet-tracking-bypass",
    name: "Fleet Tracking System Bypass",
    description: "Spoof vehicle GPS to hide actual routes, fake delivery completions, or manipulate mileage records",
    category: "Logistics Fraud",
    difficulty: "hard",
    targetSystem: "Commercial Fleet Management Systems",
    technique: "Hardware-level GPS Spoofer / Signal Injection",
    prerequisites: ["SDR hardware (HackRF/BladeRF)", "Signal generation software", "Physical proximity"],
    detectionDifficulty: 8,
    impactLevel: "critical",
    mitigation: "Multi-factor verification including odometer readings and fuel consumption analysis"
  },
  {
    id: "geofence-circumvention",
    name: "Geofence Circumvention",
    description: "Bypass geographic restrictions for streaming services, gambling apps, or compliance systems",
    category: "Compliance Evasion",
    difficulty: "medium",
    targetSystem: "Geofencing-enabled Applications",
    technique: "VPN + GPS Spoofing Combination",
    prerequisites: ["GPS spoofing capability", "IP address in target region"],
    detectionDifficulty: 5,
    impactLevel: "medium",
    mitigation: "Cross-reference IP geolocation with GPS, implement device attestation"
  },
  {
    id: "delivery-app-manipulation",
    name: "Delivery App Manipulation",
    description: "Fake delivery driver locations to accept orders without being present or claim completed deliveries",
    category: "Gig Economy Fraud",
    difficulty: "medium",
    targetSystem: "DoorDash / UberEats / Grubhub Driver Apps",
    technique: "Location Cache Manipulation / Mock Locations",
    prerequisites: ["Modified app version", "Rooted device", "Location spoofing tools"],
    detectionDifficulty: 5,
    impactLevel: "high",
    mitigation: "Real-time location verification, delivery photo confirmation, customer feedback correlation"
  },
  {
    id: "social-media-location-fake",
    name: "Social Media Location Faking",
    description: "Post content with fake locations for social engineering, alibi creation, or privacy protection",
    category: "Social Engineering",
    difficulty: "easy",
    targetSystem: "Instagram / Twitter / Snapchat / Facebook",
    technique: "Exif Data Manipulation / GPS Spoofing",
    prerequisites: ["Photo editing tools", "GPS spoofing app"],
    detectionDifficulty: 2,
    impactLevel: "low",
    mitigation: "Server-side metadata validation, user reporting mechanisms"
  },
  {
    id: "meaconing-attack",
    name: "Meaconing Attack (Signal Rebroadcasting)",
    description: "Record legitimate GPS signals and rebroadcast them at different locations/times to confuse receivers",
    category: "Advanced Signal Attacks",
    difficulty: "expert",
    targetSystem: "Military/Critical Infrastructure GPS Receivers",
    technique: "SDR-based Signal Recording and Rebroadcasting",
    prerequisites: ["High-quality SDR equipment", "Signal recording setup", "Amplifier hardware", "Line of sight"],
    detectionDifficulty: 9,
    impactLevel: "critical",
    mitigation: "Cryptographic authentication (OS-NMA), multi-constellation receivers, timing anomaly detection"
  },
  {
    id: "segment-spoofing",
    name: "Segment Spoofing (Partial Trajectory)",
    description: "Only spoof specific segments of a trajectory while maintaining real GPS for other parts",
    category: "Advanced Evasion Techniques",
    difficulty: "hard",
    targetSystem: "Insurance Telematics / Compliance Monitoring",
    technique: "Selective Signal Override / Timing-based Spoofing",
    prerequisites: ["Precise timing equipment", "Knowledge of victim route", "Signal injection capability"],
    detectionDifficulty: 8,
    impactLevel: "high",
    mitigation: "Continuous authentication, inertial navigation cross-check, machine learning anomaly detection"
  },
  {
    id: "time-manipulation",
    name: "Time-Based Location Manipulation",
    description: "Gradually shift reported location over time to avoid sudden jump detection",
    category: "Stealth Techniques",
    difficulty: "hard",
    targetSystem: "Long-term Monitoring Systems",
    technique: "Drift Simulation / Gradual Offset Introduction",
    prerequisites: ["Understanding of detection algorithms", "Precise control over spoofed coordinates"],
    detectionDifficulty: 7,
    impactLevel: "medium",
    mitigation: "Map matching algorithms, road network validation, long-term drift analysis"
  }
];

// ============================================================================
// ANOMALY DETECTION ALGORITHMS
// ============================================================================

function detectAnomalies(data: AnomalyData): DetectionResult {
  const anomalies: string[] = [];
  const methodsUsed: string[] = [];
  let confidence = 0;
  
  // Check 1: Speed Plausibility Analysis
  if (data.speeds && data.speeds.length > 1) {
    methodsUsed.push('Speed Plausibility Analysis');
    const maxSpeed = Math.max(...data.speeds);
    if (maxSpeed > 350) { // Faster than any land vehicle
      anomalies.push(`Implausible speed detected: ${maxSpeed.toFixed(1)} m/s (${(maxSpeed * 3.6).toFixed(1)} km/h)`);
      confidence += 25;
    }
    
    // Check for instantaneous acceleration
    for (let i = 1; i < data.speeds.length; i++) {
      const accel = Math.abs(data.speeds[i] - data.speeds[i-1]);
      if (accel > 10) { // More than 10 m/s² change in one interval
        anomalies.push(`Suspicious acceleration: ${accel.toFixed(2)} m/s²`);
        confidence += 15;
        break;
      }
    }
  }
  
  // Check 2: Teleportation Detection
  if (data.coordinates.length > 1) {
    methodsUsed.push('Teleportation Detection');
    for (let i = 1; i < data.coordinates.length; i++) {
      const dist = calculateDistance(data.coordinates[i-1], data.coordinates[i]);
      const timeDiff = data.timestamps[i] && data.timestamps[i-1]
        ? (new Date(data.timestamps[i]).getTime() - new Date(data.timestamps[i-1]).getTime()) / 1000
        : 1;
      const impliedSpeed = dist / timeDiff;
      
      if (impliedSpeed > 340) { // Speed of sound threshold
        anomalies.push(`Possible teleportation: ${dist.toFixed(0)}m in ${timeDiff.toFixed(1)}s`);
        confidence += 30;
        break;
      }
    }
  }
  
  // Check 3: Signal Strength Analysis
  if (data.signalStrengths && data.signalStrengths.length > 0) {
    methodsUsed.push('Signal Strength Analysis');
    const avgStrength = data.signalStrengths.reduce((a, b) => a + b, 0) / data.signalStrengths.length;
    const variance = data.signalStrengths.reduce((a, b) => a + Math.pow(b - avgStrength, 2), 0) / data.signalStrengths.length;
    
    if (variance < 0.5) {
      anomalies.push('Unusually stable signal strength (possible simulated signal)');
      confidence += 10;
    }
    
    if (avgStrength > 50) {
      anomalies.push('Abnormally high signal strength');
      confidence += 10;
    }
  }
  
  // Check 4: Satellite Count Consistency
  if (data.satelliteCounts && data.satelliteCounts.length > 0) {
    methodsUsed.push('Satellite Count Analysis');
    const uniqueCounts = new Set(data.satelliteCounts);
    if (uniqueCounts.size === 1 && data.satelliteCounts[0] === 12) {
      anomalies.push('Constant maximum satellite count (suspicious pattern)');
      confidence += 15;
    }
  }
  
  // Check 5: Coordinate Pattern Analysis
  if (data.coordinates.length > 2) {
    methodsUsed.push('Coordinate Pattern Analysis');
    const lats = data.coordinates.map(c => c.latitude);
    const lons = data.coordinates.map(c => c.longitude);
    
    // Check for too-perfect patterns
    const latVariance = lats.reduce((a, b) => a + Math.pow(b - lats.reduce((x, y) => x + y, 0) / lats.length, 2), 0) / lats.length;
    const lonVariance = lons.reduce((a, b) => a + Math.pow(b - lons.reduce((x, y) => x + y, 0) / lons.length, 2), 0) / lons.length;
    
    if (latVariance < 0.0000001 && lonVariance < 0.0000001) {
      anomalies.push('Coordinates show no natural variation');
      confidence += 20;
    }
  }
  
  // Cap confidence at 100
  confidence = Math.min(100, confidence);
  
  // Generate recommendations
  const recommendations: string[] = [];
  if (confidence > 70) {
    recommendations.push('IMMEDIATE: Investigate potential GPS spoofing attack');
    recommendations.push('Enable additional location verification methods');
    recommendations.push('Review recent location-dependent transactions');
  } else if (confidence > 40) {
    recommendations.push('Monitor location data more closely');
    recommendations.push('Consider implementing multi-factor location verification');
  }
  
  if (!recommendations.length) {
    recommendations.push('Continue standard monitoring procedures');
  }
  
  return {
    isAnomalous: confidence > 50,
    confidence,
    anomalies,
    riskScore: confidence,
    recommendations,
    detectionMethodsUsed: methodsUsed
  };
}

// ============================================================================
// VULNERABILITY ASSESSMENT
// ============================================================================

function assessVulnerability(assessment: VulnerabilityAssessment): {
  overallRisk: string;
  riskScore: number;
  findings: string[];
  recommendations: string[];
} {
  let score = 0;
  const findings: string[] = [];
  const recommendations: string[] = [];
  
  // Multi-constellation check
  if (!assessment.hasMultiConstellation) {
    score += 20;
    findings.push('Single-constellation dependency increases spoofing vulnerability');
    recommendations.push('Implement multi-GNSS support (GPS + Galileo + GLONASS + BeiDou)');
  }
  
  // Anti-spoofing check
  if (!assessment.hasAntiSpoofing) {
    score += 25;
    findings.push('No anti-spoofing measures implemented');
    recommendations.push('Enable receiver autonomous integrity monitoring (RAIM)');
    recommendations.push('Consider military-grade anti-spoofing receivers');
  }
  
  // Encrypted signals check
  if (!assessment.usesEncryptedSignals) {
    score += 15;
    findings.push('Unencrypted civilian signals are susceptible to spoofing');
    recommendations.push('Evaluate OS-NMA (Open Service Navigation Message Authentication)');
    recommendations.push('Research Chimera authentication implementation');
  }
  
  // Inertial backup check
  if (!assessment.hasInertialBackup) {
    score += 15;
    findings.push('No inertial navigation backup for cross-validation');
    recommendations.push('Integrate IMU/INS sensors for dead reckoning backup');
    recommendations.push('Implement sensor fusion algorithms');
  }
  
  // Signal monitoring check
  if (!assessment.signalMonitoringEnabled) {
    score += 15;
    findings.push('No active signal monitoring for anomaly detection');
    recommendations.push('Deploy continuous signal quality monitoring');
    recommendations.push('Implement real-time anomaly detection algorithms');
  }
  
  // System type adjustments
  switch (assessment.systemType.toLowerCase()) {
    case 'smartphone':
      score += 10;
      findings.push('Smartphone GPS receivers have limited security features');
      break;
    case 'automotive':
      score += 5;
      findings.push('Automotive systems may be targeted for theft/fraud');
      break;
    case 'aviation':
      score -= 10;
      findings.push('Aviation systems typically have enhanced security requirements');
      break;
    case 'military':
      score -= 20;
      findings.push('Military systems should use encrypted P(Y) code');
      break;
  }
  
  // GPS version assessment
  const version = parseFloat(assessment.gpsVersion);
  if (version < 3.0) {
    score += 10;
    findings.push('Outdated GPS firmware may lack security patches');
    recommendations.push('Update GPS receiver firmware to latest version');
  }
  
  score = Math.max(0, Math.min(100, score));
  
  let overallRisk: string;
  if (score >= 75) overallRisk = 'CRITICAL';
  else if (score >= 55) overallRisk = 'HIGH';
  else if (score >= 35) overallRisk = 'MEDIUM';
  else if (score >= 15) overallRisk = 'LOW';
  else overallRisk = 'MINIMAL';
  
  return {
    overallRisk,
    riskScore: score,
    findings,
    recommendations
  };
}

// ============================================================================
// SDR SPOOFING CONCEPTS
// ============================================================================

const sdrSpoofingConcepts = {
  introduction: {
    title: "Software-Defined Radio GPS Spoofing",
    description: "SDR-based GPS spoofing involves generating fake GPS signals that are stronger than authentic satellite signals, causing target receivers to lock onto the spoofed signals.",
    equipment: [
      "HackRF One / HackRF Portapack (~$300)",
      "BladeRF x40/x115 (~$400-$800)",
      "USRP B210 ($1500+)",
      "Active GPS antenna",
      "Low-noise amplifier (LNA)",
      "Computer running GNU Radio"
    ],
    legalWarning: "GPS spoofing is illegal in most jurisdictions without explicit authorization. This information is for defensive security purposes only."
  },
  techniques: [
    {
      name: "Coherent Signal Generation",
      description: "Generate signals that maintain phase coherence with real GPS signals for seamless takeover",
      complexity: "Expert",
      detectability: "Very Low"
    },
    {
      name: "Carry-off Attack",
      description: "Gradually shift the victim's perceived position away from true location",
      complexity: "Hard",
      detectability: "Low"
    },
    {
      name: "Static Spoofing",
      description: "Broadcast fixed position regardless of actual location",
      complexity: "Medium",
      detectability: "Medium"
    },
    {
      name: "Overpower Attack",
      description: "Transmit extremely strong signals to overwhelm receiver",
      complexity: "Easy",
      detectability: "High"
    }
  ],
  defenseAgainstSDR: [
    "Use antennas with directional characteristics",
    "Monitor signal power levels for anomalies",
    "Implement multi-receiver arrays for angle-of-arrival analysis",
    "Deploy encrypted/military GPS signals where available",
    "Use CRPA (Controlled Reception Pattern Antenna) arrays"
  ]
};

// ============================================================================
// SMARTPHONE SPOOFING METHODS
// ============================================================================

const smartphoneSpoofingMethods = {
  android: [
    {
      method: "Developer Options Mock Location",
      description: "Enable mock locations in Developer Settings and use a spoofing app",
      requiresRoot: false,
      difficulty: "Easy",
      detection: "Apps can detect mock location provider"
    },
    {
      method: "Xposed Framework Modules",
      description: "Use Xposed modules like Mock Mock Locations to hide spoofing",
      requiresRoot: true,
      difficulty: "Medium",
      detection: "SafetyNet/Play Integrity can detect Xposed"
    },
    {
      method: "Magisk + Systemless Root",
      description: "Use Magisk with Hide/DenyList to hide root from apps",
      requiresRoot: true,
      difficulty: "Medium",
      detection: "Some apps can still detect Magisk presence"
    },
    {
      method: "Custom ROM with Built-in Spoofing",
      description: "Flash custom ROM with integrated location spoofing",
      requiresRoot: true,
      difficulty: "Hard",
      detection: "Bootloader unlock status can be checked"
    }
  ],
  ios: [
    {
      method: "Computer-based Spoofing (Xcode/iTools)",
      description: "Connect iPhone to computer and simulate location via Xcode or third-party tools",
      requiresJailbreak: false,
      difficulty: "Easy",
      detection: "Works mainly for development, limited app compatibility"
    },
    {
      method: "Jailbreak + LocationFaker",
      description: "Install LocationFaker or similar tweak on jailbroken device",
      requiresJailbreak: true,
      difficulty: "Medium",
      detection: "Jailbreak detection is common in security-sensitive apps"
    },
    {
      method: "DFU Mode Spoofing",
      description: "Exploit DFU mode to inject fake location at lower level",
      requiresJailbreak: false,
      difficulty: "Expert",
      detection: "Very difficult to detect but highly technical"
    }
  ]
};

// ============================================================================
// API ROUTES
// ============================================================================

// Health Check
app.get('/api/health', (c) => {
  return c.json({
    status: 'operational',
    service: 'GPS Spoofing Tool',
    version: '1.0.0',
    port: 3133,
    timestamp: new Date().toISOString(),
    uptime: process.uptime()
  });
});

// Generate NMEA Sentences
app.post('/api/spoof/generate-nmea', async (c) => {
  try {
    const body = await c.req.json();
    const options: NMEAOptions = {
      latitude: body.latitude || 37.7749,
      longitude: body.longitude || -122.4194,
      altitude: body.altitude || 50,
      speed: body.speed || 0,
      course: body.course || 0,
      timestamp: body.timestamp ? new Date(body.timestamp) : new Date(),
      satellites: body.satellites || 8,
      hdop: body.hdop || 1.2,
      fixQuality: body.fixQuality || 1
    };
    
    const result = generateCompleteNMEAStream(options);
    
    return c.json({
      success: true,
      input: options,
      output: {
        gga: result.sentences[0],
        rmc: result.sentences[1],
        gsa: result.sentences[2],
        gsv: result.sentences.slice(3),
        rawStream: result.rawStream,
        parsed: {
          position: {
            latitude: options.latitude,
            longitude: options.longitude,
            altitude: options.altitude
          },
          satellites: options.satellites,
          hdop: options.hdop,
          fixQuality: options.fixQuality === 1 ? 'GPS Fix' : options.fixQuality === 2 ? 'DGPS Fix' : 'Invalid'
        }
      },
      meta: {
        generatedAt: new Date().toISOString(),
        sentenceCount: result.sentences.length
      }
    });
  } catch (error) {
    return c.json({ success: false, error: 'Invalid request body' }, 400);
  }
});

// Create Fake Trajectory
app.post('/api/spoof/trajectory', async (c) => {
  try {
    const body = await c.req.json();
    const config: TrajectoryConfig = {
      startLocation: body.startLocation || { latitude: 37.7749, longitude: -122.4194, altitude: 10 },
      endLocation: body.endLocation || { latitude: 34.0522, longitude: -118.2437, altitude: 80 },
      waypoints: body.waypoints,
      duration: body.duration || 3600,
      speedVariation: body.speedVariation !== false,
      realisticAcceleration: body.realisticAcceleration !== false
    };
    
    const trajectory = generateTrajectory(config);
    
    return c.json({
      success: true,
      config,
      trajectory: {
        points: trajectory,
        summary: {
          totalPoints: trajectory.length,
          distance: calculateDistance(config.startLocation, config.endLocation),
          averageSpeed: trajectory.reduce((sum, p) => sum + p.speed, 0) / trajectory.length,
          startTime: trajectory[0]?.timestamp,
          endTime: trajectory[trajectory.length - 1]?.timestamp
        }
      },
      nmeaStream: trajectory.map(point => ({
        timestamp: point.timestamp,
        nmea: generateCompleteNMEAStream({
          latitude: point.coordinates.latitude,
          longitude: point.coordinates.longitude,
          altitude: point.coordinates.altitude,
          speed: point.speed,
          course: point.heading
        }).rawStream
      }))
    });
  } catch (error) {
    return c.json({ success: false, error: 'Invalid request body' }, 400);
  }
});

// Simulate Attack Scenario
app.post('/api/simulate/attack', async (c) => {
  try {
    const body = await c.req.json();
    const scenarioId = body.scenarioId;
    const targetLocation: GPSCoordinates = body.targetLocation || { latitude: 37.7749, longitude: -122.4194 };
    const spoofLocation: GPSCoordinates = body.spoofLocation || { latitude: 51.5074, longitude: -0.1278 };
    
    const scenario = attackScenarios.find(s => s.id === scenarioId) || attackScenarios[0];
    
    // Generate demonstration data
    const originalNMEA = generateCompleteNMEAStream({
      latitude: targetLocation.latitude,
      longitude: targetLocation.longitude,
      altitude: 50,
      speed: 0,
      satellites: 8
    });
    
    const spoofedNMEA = generateCompleteNMEAStream({
      latitude: spoofLocation.latitude,
      longitude: spoofLocation.longitude,
      altitude: 100,
      speed: 5,
      satellites: 12,
      hdop: 0.8
    });
    
    // Simulate detection probability
    const detectionProbability = scenario.detectionDifficulty * 10;
    
    return c.json({
      success: true,
      scenario,
      simulation: {
        target: {
          actualLocation: targetLocation,
          perceivedLocation: spoofLocation,
          distanceFromActual: calculateDistance(targetLocation, spoofLocation)
        },
        beforeAttack: originalNMEA,
        afterAttack: spoofedNMEA,
        detectionAnalysis: {
          detectionProbability: `${detectionProbability}%`,
          likelyDetectionMethods: getDetectionMethodsForScenario(scenario),
          timeToDetect: estimateDetectionTime(scenario)
        }
      },
      recommendations: scenario.mitigation
    });
  } catch (error) {
    return c.json({ success: false, error: 'Invalid request body' }, 400);
  }
});

function getDetectionMethodsForScenario(scenario: AttackScenario): string[] {
  const methods: Record<string, string[]> = {
    'Transportation Fraud': ['Server-side validation', 'Route consistency checks', 'Driver verification'],
    'Gaming Exploitation': ['Teleportation detection', 'Behavioral analysis', 'Device integrity checks'],
    'Logistics Fraud': ['Odometer cross-check', 'Fuel consumption analysis', 'Multi-source verification'],
    'Compliance Evasion': ['IP-GPS correlation', 'Device attestation', 'Network fingerprinting'],
    'Gig Economy Fraud': ['Real-time verification', 'Customer confirmation', 'Photo evidence'],
    'Social Engineering': ['Metadata validation', 'User reports', 'Pattern analysis'],
    'Advanced Signal Attacks': ['Signal monitoring', 'Cryptographic auth', 'Multi-antenna systems'],
    'Advanced Evasion Techniques': ['ML anomaly detection', 'Inertial nav cross-check', 'Continuous auth'],
    'Stealth Techniques': ['Long-term drift analysis', 'Map matching', 'Road network validation']
  };
  return methods[scenario.category] || ['Standard monitoring'];
}

function estimateDetectionTime(scenario: AttackScenario): string {
  const times: Record<string, string> = {
    easy: 'Minutes to hours',
    medium: 'Hours to days',
    hard: 'Days to weeks',
    expert: 'Weeks to months (or never)'
  };
  return times[scenario.difficulty] || 'Unknown';
}

// Detect GPS Anomalies
app.post('/api/detect/anomaly', async (c) => {
  try {
    const body = await c.req.json();
    const data: AnomalyData = {
      coordinates: body.coordinates || [],
      timestamps: body.timestamps || [],
      signalStrengths: body.signalStrengths,
      satelliteCounts: body.satelliteCounts,
      speeds: body.speeds,
      accelerations: body.accelerations
    };
    
    const result = detectAnomalies(data);
    
    return c.json({
      success: true,
      inputData: {
        coordinateCount: data.coordinates.length,
        timeRange: data.timestamps.length > 0 
          ? { start: data.timestamps[0], end: data.timestamps[data.timestamps.length - 1] }
          : null
      },
      detectionResult: result,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    return c.json({ success: false, error: 'Invalid request body' }, 400);
  }
});

// NMEA Format Reference
app.get('/api/formats/nmea', (c) => {
  return c.json({
    success: true,
    formats: {
      gga: {
        fullName: 'Global Positioning System Fix Data',
        example: '$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47',
        fields: [
          { name: 'Message ID', value: 'GPGGA', description: 'Protocol and sentence type' },
          { name: 'Time', value: '123519', description: 'HHMMSS.ss UTC time' },
          { name: 'Latitude', value: '4807.038,N', description: 'DDmm.mmmm, N/S' },
          { name: 'Longitude', value: '01131.000,E', description: 'DDDmm.mmmm, E/W' },
          { name: 'Fix Quality', value: '1', description: '0=Invalid, 1=GPS, 2=DGPS, 3=PPS' },
          { name: 'Satellites', value: '08', description: 'Number of satellites tracked' },
          { name: 'HDOP', value: '0.9', description: 'Horizontal dilution of precision' },
          { name: 'Altitude', value: '545.4,M', description: 'Altitude above sea level' },
          { name: 'Geoid Separation', value: '46.9,M', description: 'Geoid to ellipsoid separation' },
          { name: 'Checksum', value: '*47', description: 'XOR checksum' }
        ]
      },
      rmc: {
        fullName: 'Recommended Minimum Specific GNSS Data',
        example: '$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A',
        fields: [
          { name: 'Message ID', value: 'GPRMC', description: 'Protocol and sentence type' },
          { name: 'Time', value: '123519', description: 'HHMMSS.ss UTC time' },
          { name: 'Status', value: 'A', description: 'A=Valid, V=Warning' },
          { name: 'Latitude', value: '4807.038,N', description: 'DDmm.mmmm, N/S' },
          { name: 'Longitude', value: '01131.000,E', description: 'DDDmm.mmmm, E/W' },
          { name: 'Speed', value: '022.4', description: 'Ground speed in knots' },
          { name: 'Course', value: '084.4', description: 'True track angle in degrees' },
          { name: 'Date', value: '230394', description: 'DDMMYY UTC date' },
          { name: 'Magnetic Variation', value: '003.1,W', description: 'Magnetic variation' }
        ]
      },
      gsa: {
        fullName: 'DOP and Active Satellites',
        example: '$GPGSA,A,3,07,02,26,27,29,05,16,12,,,,,1.8,1.2,1.4*3B',
        fields: [
          { name: 'Message ID', value: 'GPGSA', description: 'Protocol and sentence type' },
          { name: 'Mode', value: 'A', description: 'A=Automatic, M=Manual' },
          { name: 'Fix Type', value: '3', description: '1=No fix, 2=2D, 3=3D' },
          { name: 'PRN Numbers', value: '07,02,...', description: 'Satellite PRN numbers' },
          { name: 'PDOP', value: '1.8', description: 'Position dilution of precision' },
          { name: 'HDOP', value: '1.2', description: 'Horizontal DOP' },
          { name: 'VDOP', value: '1.4', description: 'Vertical DOP' }
        ]
      },
      gsv: {
        fullName: 'Satellites in View',
        example: '$GPGSV,2,1,08,01,40,083,46,02,67,157,41,03,78,235,38,04,44,291,39*79',
        fields: [
          { name: 'Message ID', value: 'GPGSV', description: 'Protocol and sentence type' },
          { name: 'Total Messages', value: '2', description: 'Number of GSV messages' },
          { name: 'Message Number', value: '1', description: 'Current message number' },
          { name: 'Satellites in View', value: '08', description: 'Total visible satellites' },
          { name: 'Satellite Info', value: 'PRN,Elev,Azim,SNR', description: 'Per-satellite data (up to 4)' }
        ]
      }
    },
    checksumCalculation: {
      algorithm: 'XOR of all characters between $ and *',
      example: 'Sentence: GPGLL -> G^P^G^L^L = checksum'
    },
    commonSentences: [
      { code: 'GGA', purpose: 'Primary position fix data' },
      { code: 'RMC', purpose: 'Recommended minimum data for navigation' },
      { code: 'GSA', purpose: 'DOP and active satellites' },
      { code: 'GSV', purpose: 'Visible satellite details' },
      { code: 'GLL', purpose: 'Latitude/longitude with time' },
      { code: 'VTG', purpose: 'Course over ground and ground speed' },
      { code: 'ZDA', purpose: 'Date and time with local zone offset' }
    ]
  });
});

// Attack Scenarios Library
app.get('/api/scenarios/library', (c) => {
  const category = c.req.query('category');
  const difficulty = c.req.query('difficulty');
  
  let filteredScenarios = [...attackScenarios];
  
  if (category) {
    filteredScenarios = filteredScenarios.filter(s => s.category.toLowerCase() === category.toLowerCase());
  }
  
  if (difficulty) {
    filteredScenarios = filteredScenarios.filter(s => s.difficulty.toLowerCase() === difficulty.toLowerCase());
  }
  
  return c.json({
    success: true,
    scenarios: filteredScenarios,
    categories: [...new Set(attackScenarios.map(s => s.category))],
    difficulties: ['easy', 'medium', 'hard', 'expert'],
    totalScenarios: filteredScenarios.length,
    disclaimer: 'This library is for authorized security testing and educational purposes only.'
  });
});

// Vulnerability Assessment
app.post('/api/assess/vulnerability', async (c) => {
  try {
    const body = await c.req.json();
    const assessment: VulnerabilityAssessment = {
      systemType: body.systemType || 'generic',
      gpsVersion: body.gpsVersion || '2.0',
      hasMultiConstellation: body.hasMultiConstellation || false,
      hasAntiSpoofing: body.hasAntiSpoofing || false,
      usesEncryptedSignals: body.usesEncryptedSignals || false,
      hasInertialBackup: body.hasInertialBackup || false,
      signalMonitoringEnabled: body.signalMonitoringEnabled || false
    };
    
    const result = assessVulnerability(assessment);
    
    return c.json({
      success: true,
      assessmentInput: assessment,
      vulnerabilityResult: result,
      defenseStrategies: {
        signalMonitoring: {
          priority: 'High',
          description: 'Continuously monitor GPS signal characteristics for anomalies',
          implementation: [
            'Track C/N0 (carrier-to-noise density ratio)',
            'Monitor signal power levels',
            'Detect abnormal AGC behavior',
            'Alert on sudden satellite configuration changes'
          ]
        },
        multiFactorVerification: {
          priority: 'Critical',
          description: 'Use multiple independent sources for location verification',
          implementation: [
            'Cross-reference with WiFi/cellular positioning',
            'Integrate IMU/accelerometer data',
            'Use map-matching algorithms',
            'Verify against known routes and constraints'
          ]
        },
        anomalyDetection: {
          priority: 'High',
          description: 'Implement ML-based anomaly detection for location data',
          implementation: [
            'Train models on normal movement patterns',
            'Detect teleportation events',
            'Identify impossible trajectories',
            'Flag suspicious velocity/acceleration profiles'
          ]
        },
        hardwareSecurity: {
          priority: 'Medium',
          description: 'Use specialized hardware for high-security applications',
          implementation: [
            'CRPA antenna arrays for direction-of-arrival analysis',
            'Military-grade receivers with encryption',
            'Hardware Security Module (HSM) integration',
            'Tamper-evident enclosures'
          ]
        }
      },
      cryptographicSolutions: {
        osnma: {
          name: 'Open Service Navigation Message Authentication',
          status: 'Being deployed by Galileo',
          effectiveness: 'High against simple spoofing attacks'
        },
        chimera: {
          name: 'Chimera Authentication',
          status: 'Planned for GPS III',
          effectiveness: 'Strong cryptographic protection'
        }
      },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    return c.json({ success: false, error: 'Invalid request body' }, 400);
  }
});

// SDR Spoofing Concepts Endpoint
app.get('/api/info/sdr-concepts', (c) => {
  return c.json({
    success: true,
    ...sdrSpoofingConcepts
  });
});

// Smartphone Spoofing Methods Endpoint
app.get('/api/info/smartphone-methods', (c) => {
  return c.json({
    success: true,
    ...smartphoneSpoofingMethods
  });
});

// Meaconing Information Endpoint
app.get('/api/info/meaconing', (c) => {
  return c.json({
    success: true,
    meaconing: {
      definition: "Meaconing is the interception and rebroadcast of navigation signals, causing receivers to compute erroneous positions or times.",
      howItWorks: [
        "Record authentic GPS signals at location A",
        "Store or transmit signals to location B via communication link",
        "Rebroadcast recorded signals with amplification at location B",
        "Target receivers at location B believe they are at location A"
      ],
      differencesFromSpoofing: [
        "Uses REAL satellite signals (not synthesized)",
        "More difficult to detect than pure spoofing",
        "Cannot create arbitrary fake positions",
        "Requires line-of-sight to real satellites at recording site",
        "Time delay introduces errors that can be detected"
      ],
      detectionMethods: [
        "Timing analysis (signal will be delayed)",
        "Multiple receiver correlation",
        "Comparison with other positioning systems",
        "Signal strength analysis (amplification artifacts)"
      ],
      countermeasures: [
        "Use encrypted military signals (cannot be retransmitted properly)",
        "Implement precise timing verification",
        "Deploy multi-constellation receivers",
        "Use directional antennas"
      ],
      historicalCases: [
        "2018 - Ship hijacking incidents in Black Sea suspected meaconing",
        "2020 - Airport disruption investigations",
        "Various military conflicts involving GPS denial"
      ]
    }
  });
});

// Segment Spoofing Information Endpoint
app.get('/api/info/segment-spoofing', (c) => {
  return c.json({
    success: true,
    segmentSpoofing: {
      definition: "Segment spoofing involves selectively spoofing only portions of a trajectory while allowing genuine GPS signals during other periods.",
      advantages: [
        "Harder to detect than continuous spoofing",
        "Can bypass static anomaly detectors",
        "Allows gradual position manipulation",
        "Reduces signature of attack"
      ],
      useCases: [
        "Insurance fraud (manipulating specific trip segments)",
        "Compliance evasion (bypassing geofences temporarily)",
        "Asset tracking manipulation",
        "Privacy preservation with selective disclosure"
      ],
      detectionChallenges: [
        "Requires continuous monitoring to detect",
        "May look like normal GPS multipath issues",
        "Short spoofing windows hard to identify",
        "Need sophisticated pattern recognition"
      ],
      advancedTechniques: [
        "Timing-based selective override",
        "Location-triggered activation",
        "Speed/heading conditional spoofing",
        "Machine learning optimized switching"
      ]
    }
  });
});

// Start Server
const port = 3133;
console.log(`
╔══════════════════════════════════════════════════════════════╗
║           GPS SPOOFING TOOL - LOCATION SIMULATOR             ║
║              SECURITI Security Audit Platform                ║
╠══════════════════════════════════════════════════════════════╣
║  Server running on: http://localhost:${port}                     ║
║  API Endpoints:                                               ║
║    POST /api/spoof/generate-nmea   - Generate NMEA sentences ║
║    POST /api/spoof/trajectory       - Create fake trajectory  ║
║    POST /api/simulate/attack        - Simulate attack         ║
║    POST /api/detect/anomaly        - Detect GPS anomalies    ║
║    GET  /api/formats/nmea          - NMEA reference          ║
║    GET  /api/scenarios/library     - Attack scenarios        ║
║    POST /api/assess/vulnerability  - Vulnerability assess    ║
║    GET  /api/health               - Health check            ║
╠══════════════════════════════════════════════════════════════╣
║  ⚠️  AUTHORIZED SECURITY TESTING ONLY ⚠️                      ║
╚══════════════════════════════════════════════════════════════╝
`);

export default {
  port,
  fetch: app.fetch
};
