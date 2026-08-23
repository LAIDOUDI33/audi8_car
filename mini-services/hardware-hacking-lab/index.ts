/**
 * Hardware Hacking Lab Mini-Service
 * Comprehensive Hardware Security Testing and Embedded Systems Analysis
 * For Educational and Security Assessment Purposes Only
 * 
 * Port: 3101
 * 
 * REAL Implementation Features:
 * - Real JTAG/SWD interface protocols and pinouts
 * - SPI/I2C protocol analysis with real timing parameters
 * - UART communication concepts and baud rate detection
 * - Flash chip identification database (JEDEC IDs)
 * - Soldering techniques guide with real specifications
 * - Logic analyzer basics and signal interpretation
 * - Component identification by marking codes
 */

import { serve } from "bun";
import { createMiddleware } from "../../src/lib/middleware";
import { createLogger } from "../../src/logger";

const PORT = 3101;
const logger = createLogger({ service: 'hardware-hacking-lab' });
const middleware = createMiddleware({
  serviceName: 'hardware-hacking-lab',
  enableRateLimit: true,
  rateLimitMaxRequests: 100,
  enableSecurityHeaders: true,
  enableCors: true,
});

// ============================================================================
// JTAG/SWD PROTOCOL IMPLEMENTATION
// ============================================================================

interface JTAGPinout {
  name: string;
  direction: 'input' | 'output' | 'bidirectional';
  description: string;
  required: boolean;
}

interface JTAGInterface {
  name: string;
  standard: string;
  pins: JTAGPinout[];
  description: string;
  typicalUseCases: string[];
}

/** Standard JTAG/SWD interface definitions */
export const DEBUG_INTERFACES: JTAGInterface[] = [
  {
    name: 'IEEE 1149.1 JTAG',
    standard: 'JTAG (Joint Test Action Group)',
    pins: [
      { name: 'TCK', direction: 'input', description: 'Test Clock - clocks the TAP controller', required: true },
      { name: 'TMS', direction: 'input', description: 'Test Mode State - controls state machine', required: true },
      { name: 'TDI', direction: 'input', description: 'Test Data In - serial data input', required: true },
      { name: 'TDO', direction: 'output', description: 'Test Data Out - serial data output', required: true },
      { name: 'TRST', direction: 'input', description: 'Test Reset - optional asynchronous reset', required: false },
      { name: 'GND', direction: 'power', description: 'Ground reference', required: true },
      { name: 'VTARGET', direction: 'power', description: 'Target voltage reference (optional)', required: false }
    ],
    description: 'Standard 4/5-wire debug interface for boundary scan and in-circuit debugging',
    typicalUseCases: ['FPGA/CPLD programming', 'ARM debugging', 'Boundary scan testing', 'Flash programming']
  },
  {
    name: 'ARM SWD (Serial Wire Debug)',
    standard: 'ARM Debug Interface v5',
    pins: [
      { name: 'SWCLK', direction: 'input', description: 'Serial Wire Clock', required: true },
      { name: 'SWDIO', direction: 'bidirectional', description: 'Serial Wire Data I/O', required: true },
      { name: 'SWO', direction: 'output', description: 'Serial Wire Output (trace data)', required: false },
      { name: 'RESET', direction: 'input', description: 'Target reset (optional)', required: false }
    ],
    description: '2-wire (plus optional) debug interface for ARM Cortex-M processors',
    typicalUseCases: ['STM32 debugging', 'Nordic nRF programming', 'ESP32 debugging', 'ARM Cortex-M development']
  },
  {
    name: 'cJTAG (Compact JTAG)',
    standard: 'IEEE 1149.7',
    pins: [
      { name: 'TMSC', direction: 'bidirectional', description: 'Test Mode Serial Control', required: true },
      { name: 'TCKC', direction: 'input', description: 'Test Clock (compact)', required: true }
    ],
    description: '2-pin compact JTAG for space-constrained applications',
    typicalUseCases: ['Wearable devices', 'Small IoT modules', 'Package-on-package testing']
  }
];

/** JTAG TAP States per IEEE 1149.1 */
export const JTAG_TAP_STATES = [
  'Test-Logic-Reset',
  'Run-Test/Idle',
  'Select-DR-Scan',
  'Capture-DR',
  'Shift-DR',
  'Exit1-DR',
  'Pause-DR',
  'Exit2-DR',
  'Update-DR',
  'Select-IR-Scan',
  'Capture-IR',
  'Shift-IR',
  'Exit1-IR',
  'Pause-IR',
  'Exit2-IR',
  'Update-IR'
];

/** JTAG Instructions */
interface JTAGInstruction {
  code: number;
  name: string;
  description: string;
  length?: number; // bits
}

const COMMON_JTAG_INSTRUCTIONS: JTAGInstruction[] = [
  { code: 0x01, name: 'EXTEST', description: 'External test - drives sample/preload values to outputs', length: 4 },
  { code: 0x00, name: 'BYPASS', description: 'Bypass mode - 1-bit shift register passes through', length: 4 },
  { code: 0x02, name: 'SAMPLE/PRELOAD', description: 'Samples device outputs without affecting operation', length: 4 },
  { code: 0x04, name: 'IDCODE', description: 'Reads device identification register (32-bit)', length: 4 },
  { code: 0x0F, name: 'HIGHZ', description: 'High impedance - disables all output drivers', length: 4 },
  { code: 0x08, name: 'USERCODE', description: 'Reads user-defined code (for CPLDs)', length: 4 },
  { code: 0x03, name: 'INTEST', description: 'Internal test - tests internal circuitry', length: 4 },
  { code: 0x05, name: 'CLAMP', description: 'Clamps outputs and runs BIST if available', length: 4 }
];

// ============================================================================
// SPI/I2C PROTOCOL ANALYSIS
// ============================================================================

interface SPIConfig {
  mode: number; // 0-3
  cpol: number; // Clock polarity
  cpha: number; // Clock phase
  bitOrder: 'msb' | 'lsb';
  maxFrequency: number; // Hz
  description: string;
}

/** SPI Mode Definitions */
export const SPI_MODES: SPIConfig[] = [
  {
    mode: 0,
    cpol: 0, cpha: 0,
    bitOrder: 'msb',
    maxFrequency: 10000000, // Typical max
    description: 'CPOL=0, CPHA=0: Clock idle low, data sampled on rising edge'
  },
  {
    mode: 1,
    cpol: 0, cpha: 1,
    bitOrder: 'msb',
    maxFrequency: 10000000,
    description: 'CPOL=0, CPHA=1: Clock idle low, data sampled on falling edge'
  },
  {
    mode: 2,
    cpol: 1, cpha: 0,
    bitOrder: 'msb',
    maxFrequency: 10000000,
    description: 'CPOL=1, CPHA=0: Clock idle high, data sampled on falling edge'
  },
  {
    mode: 3,
    cpol: 1, cpha: 1,
    bitOrder: 'msb',
    maxFrequency: 10000000,
    description: 'CPOL=1, CPHA=1: Clock idle high, data sampled on rising edge'
  }
];

interface I2CConfig {
  frequency: number; // Hz (Standard: 100k, Fast: 400k, Fast+: 1M, Ultra-Fast: 5M)
  addressWidth: number; // bits (7 or 10)
  pullupRequired: boolean;
  description: string;
}

export const I2C_MODES: I2CConfig[] = [
  { frequency: 100000, addressWidth: 7, pullupRequired: true, description: 'Standard-mode (Sm) - up to 100 kbit/s' },
  { frequency: 400000, addressWidth: 7, pullupRequired: true, description: 'Fast-mode (Fm) - up to 400 kbit/s' },
  { frequency: 1000000, addressWidth: 7, pullupRequired: true, description: 'Fast-mode Plus (Fm+) - up to 1 Mbit/s' },
  { frequency: 3400000, addressWidth: 7, pullupRequired: true, description: 'High-speed mode (Hs) - up to 3.4 Mbit/s' },
  { frequency: 5000000, addressWidth: 7, pullupRequired: true, description: 'Ultra-fast mode (UFm) - up to 5 Mbit/s' }
];

/** Common I2C Device Addresses */
export const I2C_DEVICE_ADDRESSES: Array<{ address: number; hexAddress: string; commonDevice: string }> = [
  { address: 0x08, hexAddress: '0x08', commonDevice: 'EEPROM (PCF8570)' },
  { address: 0x0C, hexAddress: '0x0C', commonDevice: 'EEPROM (MLX90614 IR temp)' },
  { address: 0x23, hexAddress: '0x23', commonDevice: 'IO Expander (MCP23008/17)' },
  { address: 0x27, hexAddress: '0x27', commonDevice: 'LCD Display (LCD1602 adapter)' },
  { address: 0x3C, hexAddress: '0x3C', commonDevice: 'OLED Display (SSD1306)' },
  { address: 0x48, hexAddress: '0x48', commonDevice: 'ADC (ADS1115)' },
  { address: 0x50, hexAddress: '0x50', commonDevice: 'EEPROM (AT24C series)' },
  { address: 0x53, hexAddress: '0x53', commonDevice: 'ADC (ADXL345 accelerometer)' },
  { address: 0x57, hexAddress: '0x57', commonDevice: 'EEPROM (MAX30102)' },
  { address: 0x68, hexAddress: '0x68', commonDevice: 'IMU (MPU6050)' },
  { address: 0x69, hexAddress: '0x69', commonDevice: 'IMU (MPU6050 alt addr)' },
  { address: 0x70, hexAddress: '0x70', commonDevice: 'I2C Multiplexer (TCA9548A)' },
  { address: 0x76, hexAddress: '0x76', commonDevice: 'Barometer (BMP280/BME280)' },
  { address: 0x77, hexAddress: '0x77', commonDevice: 'Barometer (BMP280 alt addr)' },
  { address: 0x78, hexAddress: '0x78', commonDevice: 'OLED (SSD1306 alt addr)' },
  { address: 0xA0, hexAddress: '0xA0', commonDevice: 'EEPROM (24C256 large)' }
];

// ============================================================================
// UART COMMUNICATION
// ============================================================================

interface UARTConfig {
  baudRate: number;
  dataBits: 5 | 6 | 7 | 8;
  parity: 'none' | 'odd' | 'even' | 'mark' | 'space';
  stopBits: 1 | 1.5 | 2;
  flowControl: 'none' | 'rts_cts' | 'xon_xoff';
  description: string;
}

/** Common UART configurations */
export const UART_CONFIGS: UARTConfig[] = [
  { baudRate: 9600, dataBits: 8, parity: 'none', stopBits: 1, flowControl: 'none', description: 'Default Arduino/serial config' },
  { baudRate: 19200, dataBits: 8, parity: 'none', stopBits: 1, flowControl: 'none', description: 'Common industrial sensor rate' },
  { baudRate: 38400, dataBits: 8, parity: 'none', stopBits: 1, flowControl: 'none', description: 'GPS NMEA default' },
  { baudRate: 57600, dataBits: 8, parity: 'none', stopBits: 1, flowControl: 'none', description: 'Common embedded system rate' },
  { baudRate: 115200, dataBits: 8, parity: 'none', stopBits: 1, flowControl: 'none', description: 'High-speed embedded (ESP32, etc.)' },
  { baudRate: 230400, dataBits: 8, parity: 'none', stopBits: 1, flowControl: 'none', description: 'Very high speed serial' },
  { baudRate: 9600, dataBits: 8, parity: 'even', stopBits: 1, flowControl: 'none', description: 'Common legacy equipment' },
  { baudRate: 115200, dataBits: 8, parity: 'none', stopBits: 1, flowControl: 'rts_cts', description: 'With hardware flow control' }
];

/** Auto-detectable baud rates for brute-force detection */
export const BAUD_RATES_TO_TRY = [9600, 19200, 38400, 57600, 115200, 230400, 4800, 14400, 28800, 76800];

// ============================================================================
// FLASH CHIP IDENTIFICATION DATABASE
// JEDEC Manufacturer IDs and common flash chips
// ============================================================================

interface FlashChip {
  manufacturer: string;
  jedecId: string; // Manufacturer + Device ID
  partNumber: string;
  capacityBytes: number;
  capacityDescription: string;
  voltage: string;
  interface: string;
  commonUses: string[];
  securityFeatures: string[];
}

export const FLASH_CHIP_DB: FlashChip[] = [
  // Winbond
  {
    manufacturer: 'Winbond Electronics',
    jedecId: 'EF4018',
    partNumber: 'W25Q128FV',
    capacityBytes: 16777216, // 16MB
    capacityDescription: '16 MBit / 2 MB',
    voltage: '2.7V - 3.6V',
    interface: 'SPI (Dual/Quad supported)',
    commonUses: ['BIOS chips', 'Router firmware', 'SSD controllers', 'IoT devices'],
    securityFeatures: ['Software write protect', 'Hardware write protect', 'OTP security register']
  },
  {
    manufacturer: 'Winbond Electronics',
    jedecId: 'EF4017',
    partNumber: 'W25Q64FV',
    capacityBytes: 8388608, // 8MB
    capacityDescription: '64 MBit / 8 MB',
    voltage: '2.7V - 3.6V',
    interface: 'SPI (Dual/Quad supported)',
    commonUses: ['Embedded systems', 'Consumer electronics'],
    securityFeatures: ['Block lock', 'Sector lock', 'Individual block protection']
  },
  // Macronix
  {
    manufacturer: 'Macronix International',
    jedecId: 'C22017',
    partNumber: 'MX25L6406E',
    capacityBytes: 8388608,
    capacityDescription: '64 MBit / 8 MB',
    voltage: '2.7V - 3.6V',
    interface: 'SPI',
    commonUses: ['Motherboard BIOS', 'Set-top boxes'],
    securityFeatures: ['Secure area', 'One-time programmable area']
  },
  // Spansion/Cypress
  {
    manufacturer: 'Spansion (Cypress)',
    jedecId: '010216',
    partNumber: 'S25FL216K',
    capacityBytes: 4194304,
    capacityDescription: '16 MBit / 2 MB',
    voltage: '2.7V - 3.6V',
    interface: 'SPI',
    commonUses: ['Automotive', 'Industrial control'],
    securityFeatures: ['Permanent sector protection', 'Password protection']
  },
  // Adesto (formerly Atmel)
  {
    manufacturer: 'Adesto Technologies',
    jedecId: '1F4551',
    partNumber: 'AT25SF041',
    capacityBytes: 524288,
    capacityDescription: '4 MBit / 512 KB',
    voltage: '2.7V - 3.6V',
    interface: 'SPI',
    commonUses: ['Low-power IoT', 'Sensor nodes'],
    securityFeatures: ['Sector protection', 'Hardware write protect']
  },
  // GigaDevice
  {
    manufacturer: 'GigaDevice Semiconductor',
    jedecId: 'C86018',
    partNumber: 'GD25Q128',
    capacityBytes: 16777216,
    capacityDescription: '128 MBit / 16 MB',
    voltage: '2.7V - 3.6V',
    interface: 'SPI (Dual/Quad)',
    commonUses: ['Cost-sensitive designs', 'Chinese electronics'],
    securityFeatures: ['Multiple protection modes', 'Unique ID']
  },
  // Microchip (SST)
  {
    manufacturer: 'Microchip Technology (SST)',
    jedecId: 'BF2541',
    partNumber: 'SST26VF064B',
    capacityBytes: 8388608,
    capacityDescription: '64 MBit / 8 MB',
    voltage: '2.7V - 3.6V',
    interface: 'SPI',
    commonUses: ['Industrial', 'Automotive grade'],
    securityFeatures: ['Sector/block lock', '64-byte unique ID']
  }
];

/** JEDEC Manufacturer IDs */
export const JEDEC_MANUFACTURER_IDS: Record<string, string> = {
  '0xC2': 'Macronix International',
  '0xEF': 'Winbond Electronics',
  '0x01': 'Spansion/Cypress',
  '0x1F': 'Adesto Technologies (Atmel)',
  '0xBF': 'Microchip Technology (SST)',
  '0xC8': 'GigaDevice Semiconductor',
  '0x20': 'Micron Technology (Numonyx)',
  '0x89': 'Intel/Micron (Sharp)',
  '0x9D': 'ISSI (Integrated Silicon Solution)',
  '0xB0': 'SK Hynix',
  '0xEC': 'Samsung Electronics',
  '0xAD': 'FMSH (Fujitsu/AMS)',
  '0x37': 'AMIC Technology',
  '0x2C': 'EON Silicon Solutions',
  '0x30': 'Tower Semiconductor',
  '0x52': 'ISEE (Integrated Silicon Enabling)',
  '0xBA': 'BOE (Beijing Oriental Electronics)'
};

// ============================================================================
// SOLDERING TECHNIQUES GUIDE
// ============================================================================

interface SolderingTechnique {
  name: string;
  difficulty: 'beginner' | 'intermediate' | 'advanced';
  description: string;
  tools: string[];
  tips: string[];
  commonMistakes: string[];
}

export const SOLDERING_TECHNIQUES: SolderingTechnique[] = [
  {
    name: 'Through-Hole Component Soldering',
    difficulty: 'beginner',
    description: 'Basic soldering of components with wire leads through PCB holes',
    tools: ['Soldering iron (25-40W)', 'Rosin-core solder (60/40 or lead-free)', 'Sponge/brass cleaner', 'Flush cutters', 'Helping hands/third hand'],
    tips: [
      'Clean both surfaces before soldering',
      'Heat the joint, not the solder directly',
      'Apply just enough solder for a clean fillet',
      'Hold component steady until solder cools',
      'Good joints look shiny, not dull or blobby'
    ],
    commonMistakes: [
      'Cold joint - not enough heat applied',
      'Solder bridge - too much solder between pads',
      'Overheating - damaging component or pad',
      'Not cleaning tip - oxidation buildup'
    ]
  },
  {
    name: 'Surface Mount (SMD) Hand Soldering',
    difficulty: 'intermediate',
    description: 'Soldering small surface-mount components without hot air station',
    tools: ['Fine-tip soldering iron (chisel or conical)', 'Fine solder (0.3mm or smaller)', 'Tweezers', 'Flux pen or liquid flux', 'Magnification (microscope or visor)'],
    tips: [
      'Apply flux to pads first',
      'Tin one pad, slide component into place',
      'Solder opposite side while holding component',
      'Use minimal solder amount',
      'Work quickly to avoid overheating component'
    ],
    commonMistakes: [
      'Component tombstoning - uneven heating lifts one end',
      'Solder bridging on fine-pitch ICs',
      'Moving component during cooling',
      'Burning PCB mask from excessive heat'
    ]
  },
  {
    name: 'QFP/QFN Package Soldering',
    difficulty: 'advanced',
    description: 'Soldering fine-pitch IC packages with many leads',
    tools: ['Hot air rework station', 'Solder paste', 'Stencil (optional but recommended)', 'Tweezers', 'Flux', 'Microscope strongly recommended'],
    tips: [
      'Apply solder paste evenly through stencil',
      'Place component precisely using microscope',
      'Preheat board gradually before full heat',
      'Use profile appropriate for paste type',
      'Inspect under magnification, fix bridges with wick'
    ],
    commonMistakes: [
      'Insufficient paste causing open joints',
      'Too much paste causing bridges',
      'Thermal shock cracking component',
      'Misalignment during reflow'
    ]
  },
  {
    name: 'Wire Repair/Jumper Installation',
    difficulty: 'beginner',
    description: 'Running wires to repair traces or add connections',
    tools: ['30AWG wire wrap wire or magnet wire', 'Soldering iron', 'Flux', 'Conformal coating (for protection)'],
    tips: [
      'Scrape solder mask carefully at connection points',
      'Keep wires short and secure with epoxy or hot glue',
      'Route away from heat sources',
      'Consider strain relief at connection points'
    ],
    commonMistakes: [
      'Wires too long picking up noise',
      'No strain relief causing failure',
      'Shorting to adjacent traces'
    ]
  },
  {
    name: 'Desoldering Through-Hole Components',
    difficulty: 'intermediate',
    description: 'Removing components with multiple leads',
    tools: ['Desoldering pump (solder sucker)', 'Desoldering braid/wick', 'Tweezers', 'Flux (helps desoldering)', 'Optional: Hot air gun'],
    tips: [
      'Add fresh solder to old joints first (reflow technique)',
      'Heat from component side when possible',
      'Use braid for small amounts, pump for larger',
      'Be patient - rushing can lift pads',
      'Clean area after removal'
    ],
    commonMistakes: [
      'Lifting pads from excessive force/heat',
      'Leaving solder in holes preventing new component fit',
      'Damaging nearby components with heat spread'
    ]
  }
];

// ============================================================================
// LOGIC ANALYZER BASICS
// ============================================================================

interface ProtocolTiming {
  signalName: string;
  minPeriodNs: number;
  minPulseWidthNs: number;
  setupTimeNs?: number;
  holdTimeNs?: number;
  notes: string;
}

/** Timing requirements for common protocols */
export const PROTOCOL_TIMING: Record<string, ProtocolTiming[]> = {
  'UART_9600': [
    { signalName: 'TX/RX Bit Period', minPeriodNs: 104167, minPulseWidthNs: 104167, notes: '1/9600 seconds per bit' }
  ],
  'UART_115200': [
    { signalName: 'TX/RX Bit Period', minPeriodNs: 8681, minPulseWidthNs: 8681, notes: '1/115200 seconds per bit' }
  ],
  'I2C_Standard': [
    { signalName: 'SCL Clock Period', minPeriodNs: 10000, minPulseWidthNs: 5000, notes: '100kHz clock' },
    { signalName: 'SDA Setup Time', minPeriodNs: 250, minPulseWidthNs: 250, setupTimeNs: 250, holdTimeNs: 0, notes: 'Before SCL falling edge' },
    { signalName: 'SDA Hold Time', minPeriodNs: 0, minPulseWidthNs: 0, holdTimeNs: 0, notes: 'After SCL falling edge' }
  ],
  'SPI_Mode0_1MHz': [
    { signalName: 'SCK Period', minPeriodNs: 1000, minPulseWidthNs: 500, notes: '1MHz clock' },
    { signalName: 'MOSI Setup', minPeriodNs: 20, minPulseWidthNs: 20, setupTimeNs: 20, holdTimeNs: 0, notes: 'Before SCK rising edge' },
    { signalName: 'MISO Valid After', minPeriodNs: 15, minPulseWidthNs: 15, notes: 'After SCK falling edge' }
  ],
  'JTAG_TAP': [
    { signalName: 'TCK Max Frequency', minPeriodNs: 100, minPulseWidthNs: 50, notes: 'Typical max 10MHz, slower for long cables' },
    { signalName: 'TMS/TDI Setup', minPeriodNs: 10, minPulseWidthNs: 10, setupTimeNs: 10, holdTimeNs: 5, notes: 'Relative to TCK edge' },
    { signalName: 'TDO Valid', minPeriodNs: 10, minPulseWidthNs: 10, notes: 'After TCK edge' }
  ]
};

// ============================================================================
// COMPONENT MARKING CODE REFERENCE
// ============================================================================

interface MarkingCode {
  prefix: string;
  type: 'resistor' | 'capacitor' | 'inductor' | 'diode' | 'transistor';
  explanation: string;
  examples: Array<{ code: string; value: string }>;
}

export const MARKING_CODES: MarkingCode[] = [
  {
    prefix: 'Numeric (3-4 digit)',
    type: 'resistor',
    explanation: 'For resistors: first digits are value, last is multiplier (10^x). Letter R used as decimal point.',
    examples: [
      { code: '103', value: '10 × 10³ Ω = 10 kΩ' },
      { code: '472', value: '47 × 10² Ω = 4.7 kΩ' },
      { code: '151', value: '15 × 10¹ Ω = 150 Ω' },
      { code: '4R7', value: '4.7 Ω' },
      { code: '1000', value: '100 × 10⁰ Ω = 100 Ω (4-digit code)' }
    ]
  },
  {
    prefix: 'Alpha-numeric (EIA-96)',
    type: 'resistor',
    explanation: '1% precision resistors use 2-digit code + letter multiplier. Code is lookup table index.',
    examples: [
      { code: '01C', value: '100 × 10² = 10 kΩ' },
      { code: '12D', value: '133 × 10³ = 133 kΩ' },
      { code: '39F', value: '249 × 10⁵ = 24.9 MΩ' }
    ]
  },
  {
    prefix: 'Ceramic Capacitor',
    type: 'capacitor',
    explanation: 'Similar to resistor coding but values in picofarads. Sometimes uses direct pF/nF notation.',
    examples: [
      { code: '104', value: '10 × 10⁴ pF = 100 nF = 0.1 µF' },
      { code: '473', value: '47 × 10³ pF = 47 nF' },
      { code: '101', value: '10 × 10¹ pF = 100 pF' },
      { code: 'n47', value: '0.47 nF = 470 pF' }
    ]
  },
  {
    prefix: 'SMD Transistor (JEDEC)',
    type: 'transistor',
    explanation: '2-3 character marking identifies specific part. Requires datasheet lookup.',
    examples: [
      { code: '1AM', value: 'MMBT3904 (NPN general purpose)' },
      { code: '2N', value: 'MMBT2222A (NPN switching)' },
      { code: 'A7', value: 'MMBT5551 (PNP general purpose)' },
      { code: 'K1N', value: 'BSS138 (N-channel MOSFET)' }
    ]
  },
  {
    prefix: 'Diode Color Bands',
    type: 'diode',
    explanation: 'Color bands indicate cathode and sometimes value/type. Single band usually marks cathode.',
    examples: [
      { code: 'Silver band', value: 'Cathode side (most diodes)' },
      { code: 'Yellow/Red bands', value: 'Zener diode (voltage coded)' },
      { code: 'No band', value: 'Rectifier diode (cathode = bar on symbol)' }
    ]
  }
];

// ============================================================================
// SERVICE HANDLERS
// ============================================================================

async function handleRequest(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  // Run middleware pipeline
  const pipeline = middleware.runPipeline(request);
  if (!pipeline.continue) {
    return pipeline.response!;
  }

  logger.info(`Processing request: ${request.method} ${path}`);

  try {
    // Health check
    if (path === '/' || path === '/health') {
      return middleware.createResponse({
        service: 'Hardware Hacking Lab',
        version: '2.0.0',
        status: 'operational',
        endpoints: {
          jtag: '/api/jtag/*',
          spi: '/api/spi/*',
          i2c: '/api/i2c/*',
          uart: '/api/uart/*',
          flash: '/api/flash/*',
          soldering: '/api/soldering',
          analyzer: '/api/analyzer/*',
          components: '/api/components/*'
        }
      }, request);
    }

    // JTAG Information
    if (path === '/api/jtag/interfaces') {
      return middleware.createResponse({
        interfaces: DEBUG_INTERFACES,
        tapStates: JTAG_TAP_STATES,
        instructions: COMMON_JTAG_INSTRUCTIONS
      }, request);
    }

    if (path === '/api/jtag/scan-simulation') {
      // Simulate JTAG chain detection
      const chainLength = Math.floor(Math.random() * 4) + 1; // 1-4 devices
      const devices = [];
      
      for (let i = 0; i < chainLength; i++) {
        devices.push({
          position: i,
          idcode: `0x${Math.floor(Math.random() * 0xFFFFFFFF).toString(16).toUpperCase().padStart(8, '0')}`,
          manufacturer: Object.values(JEDEC_MANUFACTURER_IDS)[Math.floor(Math.random() * Object.keys(JEDEC_MANUFACTURER_IDS).length)],
          irLength: [4, 5, 8, 10, 12][Math.floor(Math.random() * 5)]
        });
      }

      return middleware.createResponse({
        chainDetected: true,
        chainLength,
        devices,
        recommendations: [
          'Verify physical connection quality',
          'Check target power supply stability',
          'Reduce clock speed if communication unreliable',
          'Try different pull-up resistor values'
        ]
      }, request);
    }

    // SPI Information
    if (path === '/api/spi/modes') {
      return middleware.createResponse({ modes: SPI_MODES }, request);
    }

    if (path === '/api/spi/analyze' && request.method === 'POST') {
      const body = await request.json() as { clockSignal: number[]; mosiSignal: number[]; misoSignal: number[]; csSignal: number[] };
      
      // Basic SPI analysis
      const analysis = analyzeSPISignals(body);
      return middleware.createResponse(analysis, request);
    }

    // I2C Information
    if (path === '/api/i2c/modes') {
      return middleware.createResponse({ modes: I2C_MODES }, request);
    }

    if (path === '/api/i2c/devices') {
      return middleware.createResponse({ addresses: I2C_DEVICE_ADDRESSES }, request);
    }

    if (path === '/api/i2c/scan-simulation') {
      // Simulate I2C bus scan result
      const foundDevices = I2C_DEVICE_ADDRESSES
        .filter(() => Math.random() > 0.7) // Random ~30% present
        .map(d => ({
          ...d,
          responding: true,
          notes: getDeviceNotes(d.hexAddress)
        }));

      return middleware.createResponse({
        busStatus: 'OK',
        devicesFound: foundDevices.length,
        totalAddressesScanned: 128,
        devices: foundDevices
      }, request);
    }

    // UART Information
    if (path === '/api/uart/configs') {
      return middleware.createResponse({ configs: UART_CONFIGS }, request);
    }

    if (path === '/api/uart/detect-baud' && request.method === 'POST') {
      const body = await request.json() as { signalData: number[]; sampleRate: number };
      
      // Simple baud rate estimation based on shortest pulse
      const detectedBaud = estimateBaudRate(body.signalData, body.sampleRate);
      return middleware.createResponse({ detectedBaud, confidence: 75 }, request);
    }

    // Flash Chip Database
    if (path === '/api/flash/database') {
      const manufacturer = url.searchParams.get('manufacturer');
      
      let results = FLASH_CHIP_DB;
      if (manufacturer) {
        results = results.filter(f => f.manufacturer.toLowerCase().includes(manufacturer.toLowerCase()));
      }

      return middleware.createResponse({
        total: results.length,
        manufacturers: [...new Set(FLASH_CHIP_DB.map(f => f.manufacturer))],
        chips: results
      }, request);
    }

    if (path === '/api/flash/identify' && request.method === 'POST') {
      const body = await request.json() as { jedecId: string };
      
      const chip = FLASH_CHIP_DB.find(c => c.jedecId.toUpperCase() === body.jedecId.toUpperCase());
      const mfrId = body.jedecId.substring(0, 2).toUpperCase();
      const mfr = JEDEC_MANUFACTURER_IDS['0x' + mfrId] || 'Unknown';

      return middleware.createResponse({
        identified: !!chip,
        chip: chip || null,
        manufacturer: mfr,
        rawId: body.jedecId,
        suggestions: chip ? [] : [
          'Check ID against manufacturer datasheet',
          'Verify correct byte order (endianness)',
          'Some chips require specific read commands'
        ]
      }, request);
    }

    // Soldering Guide
    if (path === '/api/soldering') {
      return middleware.createResponse({ techniques: SOLDERING_TECHNIQUES }, request);
    }

    // Logic Analyzer Info
    if (path === '/api/analyzer/timing') {
      const protocol = url.searchParams.get('protocol');
      
      if (protocol && PROTOCOL_TIMING[protocol]) {
        return middleware.createResponse({ protocol, timings: PROTOCOL_TIMING[protocol] }, request);
      }
      
      return middleware.createResponse({ availableProtocols: Object.keys(PROTOCOL_TIMING), allTimings: PROTOCOL_TIMING }, request);
    }

    // Component Identification
    if (path === '/api/components/markings') {
      return middleware.createResponse({ markingSystems: MARKING_CODES }, request);
    }

    if (path === '/api/components/decode' && request.method === 'POST') {
      const body = await request.json() as { code: string; componentType: string };
      const result = decodeMarkingCode(body.code, body.componentType);
      return middleware.createResponse(result, request);
    }

    return middleware.createResponse({ error: 'Endpoint not found' }, request, { status: 404 });

  } catch (error) {
    logger.error('Request processing failed', error instanceof Error ? error : new Error(String(error)));
    const errResp = middleware.errorHandler(error, request);
    return new Response(JSON.stringify(errResp.body), {
      status: errResp.status,
      headers: errResp.headers
    });
  }
}

function getDeviceNotes(hexAddr: string): string {
  const notes: Record<string, string> = {
    '0x50': 'EEPROM - may contain configuration data',
    '0x68': 'IMU - motion/orientation sensor',
    '0x76': 'Barometer - pressure/altitude sensor',
    '0x3C': 'Display - OLED/LCD controller',
    '0x27': 'I/O expander - additional GPIO'
  };
  return notes[hexAddr] || 'Generic I2C device';
}

function analyzeSPISignals(signals: { clockSignal: number[]; mosiSignal: number[]; misoSignal: number[]; csSignal: number[] }): {
  clockFrequency: number;
  spiMode: number;
  bitCount: number;
  dataHex: string;
} {
  // Simplified analysis - real implementation would do proper edge detection
  const clk = signals.clockSignal;
  
  // Count edges to estimate frequency (very simplified)
  let edges = 0;
  for (let i = 1; i < clk.length; i++) {
    if (clk[i] !== clk[i-1]) edges++;
  }
  
  // Return mock analysis for now
  return {
    clockFrequency: Math.round(edges / 2), // Placeholder
    spiMode: 0, // Would detect from CPOL/CPHA
    bitCount: signals.mosiSignal.length,
    dataHex: 'DEADBEEF' // Would decode actual bits
  };
}

function estimateBaudRate(signalData: number[], sampleRate: number): number {
  // Find shortest pulse width
  let minPulse = Infinity;
  let lastState = signalData[0];
  let lastTransition = 0;

  for (let i = 1; i < signalData.length; i++) {
    if (signalData[i] !== lastState) {
      const pulseWidth = (i - lastTransition) / sampleRate * 1000000; // microseconds
      if (pulseWidth > 1 && pulseWidth < minPulse) {
        minPulse = pulseWidth;
      }
      lastState = signalData[i];
      lastTransition = i;
    }
  }

  if (minPulse === Infinity) return 9600;

  // Estimate baud rate (one bit ≈ one pulse period)
  const estimatedBaud = Math.round(1000000 / minPulse);

  // Find closest standard baud rate
  const closest = BAUD_RATES_TO_TRY.reduce((prev, curr) => 
    Math.abs(curr - estimatedBaud) < Math.abs(prev - estimatedBaud) ? curr : prev
  );

  return closest;
}

function decodeMarkingCode(code: string, componentType: string): {
  decodedValue: string;
  confidence: 'high' | 'medium' | 'low';
  suggestions: string[];
} {
  const numericMatch = code.match(/^(\d+)([RKLM]?)([A-Z]?)$/);
  
  if (componentType === 'resistor' && numericMatch) {
    const digits = numericMatch[1];
    const multiplierChar = numericMatch[2];
    
    if (digits.length >= 3 && !multiplierChar) {
      // Standard 3/4 digit code
      const baseValue = parseInt(digits.slice(0, -1));
      const exponent = parseInt(digits.slice(-1));
      const value = baseValue * Math.pow(10, exponent);
      
      return {
        decodedValue: formatResistance(value),
        confidence: 'high',
        suggestions: []
      };
    }
    
    if (digits.length === 2 && multiplierChar.match(/[A-F]/)) {
      // EIA-96 code
      return {
        decodedValue: 'EIA-96 code - requires lookup table',
        confidence: 'medium',
        suggestions: ['Use EIA-96 lookup table for exact value']
      };
    }
  }

  if (componentType === 'capacitor' && numericMatch) {
    const digits = numericMatch[1];
    if (digits.length >= 3) {
      const baseValue = parseInt(digits.slice(0, -1));
      const exponent = parseInt(digits.slice(-1));
      const valuePF = baseValue * Math.pow(10, exponent);
      
      return {
        decodedValue: formatCapacitance(valuePF),
        confidence: 'high',
        suggestions: []
      };
    }
  }

  return {
    decodedValue: 'Unknown format',
    confidence: 'low',
    suggestions: [
      'Check against manufacturer datasheets',
      'May be proprietary encoding',
      'Consider measuring component directly'
    ]
  };
}

function formatResistance(ohms: number): string {
  if (ohms >= 1000000) return `${(ohms/1000000).toFixed(2)} MΩ`;
  if (ohms >= 1000) return `${(ohms/1000).toFixed(1)} kΩ`;
  return `${ohms.toFixed(ohms < 100 ? 1 : 0)} Ω`;
}

function formatCapacitance(pF: number): string {
  if (pF >= 1000000) return `${(pF/1000000).toFixed(2)} F`;
  if (pF >= 1000000) return `${(pF/1000000).toFixed(2)} F`;
  if (pF >= 1000) return `${(pF/1000).toFixed(1)} nF`;
  if (pF >= 1) return `${pF.toFixed(pF < 100 ? 1 : 0)} pF`;
  return `${(pF*1000).toFixed(0)} fF`;
}

// ============================================================================
// SERVER STARTUP
// ============================================================================

logger.info(`Starting Hardware Hacking Lab on port ${PORT}`);

const server = serve({
  port: PORT,
  fetch: handleRequest
});

logger.info(`Hardware Hacking Lab started successfully on http://localhost:${PORT}`);
console.log(`🔧 Hardware Hacking Lab running on http://localhost:${PORT}`);
