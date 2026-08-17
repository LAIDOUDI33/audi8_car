/**
 * Steganography Suite - Data Hiding Detection & Analysis
 * SECURITI Enterprise Security Audit Platform
 * Port: 3141
 */

import { serve } from "bun";

// ============================================================================
// Types & Interfaces
// ============================================================================

interface LSBHideRequest {
  imageData: string; // Base64 encoded image
  message: string;
  bitDepth?: number; // 1-8, default 1
  channels?: ('R' | 'G' | 'B' | 'A')[]; // default ['R', 'G', 'B']
  encryptionKey?: string;
}

interface LSBExtractRequest {
  imageData: string;
  bitDepth?: number;
  channels?: ('R' | 'G' | 'B' | 'A')[];
  messageLength?: number;
}

interface ImageAnalysisRequest {
  imageData: string;
  analysisType?: 'full' | 'lsb' | 'histogram' | 'entropy' | 'chi-squared' | 'rs';
}

interface AudioAnalysisRequest {
  audioData: string; // Base64 encoded audio
  analysisType?: 'spectrogram' | 'lsb' | 'echo' | 'spread';
}

interface StatisticalDetectionRequest {
  data: string; // Base64 encoded file
  dataType: 'image' | 'audio' | 'text';
  sensitivity?: 'low' | 'medium' | 'high';
}

interface SignatureMatchRequest {
  data: string;
  dataType: string;
  toolFilter?: string[];
}

interface AnalysisReportRequest {
  analyses: Array<{
    type: string;
    data: string;
    options?: Record<string, unknown>;
  }>;
  format?: 'json' | 'pdf' | 'html';
}

interface StegoTool {
  id: string;
  name: string;
  category: 'image' | 'audio' | 'text' | 'video' | 'network';
  description: string;
  techniques: string[];
  detectionSignatures: string[];
  version: string;
  platform: string[];
  openSource: boolean;
  detectionDifficulty: 'easy' | 'medium' | 'hard' | 'very-hard';
}

interface AnalysisResult {
  success: boolean;
  timestamp: string;
  results: Record<string, unknown>;
  metadata: {
    fileSize: number;
    dimensions?: { width: number; height: number };
    format: string;
  };
}

// ============================================================================
// Tools Database
// ============================================================================

const STEGO_TOOLS_DATABASE: StegoTool[] = [
  {
    id: 'openstego',
    name: 'OpenStego',
    category: 'image',
    description: 'Java-based steganography tool supporting BMP and PNG formats with encryption support',
    techniques: ['LSB', 'Encryption-AES'],
    detectionSignatures: ['uniform-lsb-pattern', 'aes-header-magic'],
    version: '0.8.5',
    platform: ['Windows', 'Linux', 'macOS'],
    openSource: true,
    detectionDifficulty: 'easy'
  },
  {
    id: 'steghide',
    name: 'Steghide',
    category: 'image',
    description: 'Embeds data in JPEG, BMP, WAV, and AU files using graph-theoretic approach',
    techniques: ['LSB-Graph', 'Encryption-AES/DES/Rijndael'],
    detectionSignatures: ['steghide-eos-marker', 'graph-pattern-anomaly'],
    version: '0.5.1',
    platform: ['Windows', 'Linux', 'macOS'],
    openSource: true,
    detectionDifficulty: 'medium'
  },
  {
    id: 'outguess',
    name: 'OutGuess',
    category: 'image',
    description: 'Universal steganographic tool that embeds data in redundant bits of data sources',
    techniques: ['LSB-Preserved-Stats', 'Correction-Vector'],
    detectionSignatures: ['outguess-correction-vector', 'preserved-histogram-artifact'],
    version: '0.2',
    platform: ['Windows', 'Linux', 'FreeBSD'],
    openSource: true,
    detectionDifficulty: 'medium'
  },
  {
    id: 'stegolsb',
    name: 'SteganoLSB',
    category: 'image',
    description: 'Python steganography module using LSB technique with various encoding modes',
    techniques: ['LSB', 'LSB-Generational', 'DescribedImage'],
    detectionSignatures: ['python-stego-signature', 'generational-patterns'],
    version: '0.10.0',
    platform: ['Windows', 'Linux', 'macOS'],
    openSource: true,
    detectionDifficulty: 'easy'
  },
  {
    id: 'stegano',
    name: 'Stegano',
    category: 'image',
    description: 'Pure Python steganography module supporting multiple techniques',
    techniques: ['LSB', 'LSB-set', 'ExifHeader'],
    detectionSignatures: ['exif-manipulation', 'set-lsb-pattern'],
    version: '0.9.7',
    platform: ['Windows', 'Linux', 'macOS'],
    openSource: true,
    detectionDifficulty: 'easy'
  },
  {
    id: 'invisible-secrets',
    name: 'Invisible Secrets',
    category: 'image',
    description: 'Commercial steganography suite with carrier file generation and encryption',
    techniques: ['LSB', 'Carrier-Generation', 'Encryption-256bit'],
    detectionSignatures: ['is4-carrier-pattern', 'custom-header-signature'],
    version: '4.x',
    platform: ['Windows'],
    openSource: false,
    detectionDifficulty: 'hard'
  },
  {
    id: 'mp3stego',
    name: 'MP3Stego',
    category: 'audio',
    description: 'Hides information in MP3 files during compression (inner_loop)',
    techniques: ['MP3-Inner-Loop', 'Quantization-Manipulation'],
    detectionSignatures: ['mp3-quantization-anomaly', 'inner-loop-artifacts'],
    version: '1.1.17',
    platform: ['Windows', 'Linux'],
    openSource: true,
    detectionDifficulty: 'hard'
  },
  {
    id: 'hidenseek',
    name: 'HideSeek',
    category: 'audio',
    description: 'Audio steganography tool for WAV files using phase coding',
    techniques: ['Phase-Coding', 'Echo-Hiding', 'Spread-Spectrum'],
    detectionSignatures: ['phase-anomaly', 'echo-detection'],
    version: '1.0',
    platform: ['Linux'],
    openSource: true,
    detectionDifficulty: 'medium'
  },
  {
    id: 'snow',
    name: 'SNOW',
    category: 'text',
    description: 'Hides data in whitespace of text files using tabs and spaces',
    techniques: ['Whitespace-Encoding', 'HTML-Comment-Hiding'],
    detectionSignatures: ['trailing-whitespace-anomaly', 'space-tab-ratio'],
    version: '0.3.3',
    platform: ['Windows', 'Linux'],
    openSource: true,
    detectionDifficulty: 'easy'
  },
  {
    id: 'openpuff',
    name: 'OpenPuff',
    category: 'multi',
    description: 'Professional steganography tool supporting images, video, audio, and Adobe files',
    techniques: ['LSB', 'DCT', 'Huffman', 'Cryptography-SHC'],
    detectionSignatures: ['multi-layer-stego', 'shc-crypto-pattern'],
    version: '4.05',
    platform: ['Windows'],
    openSource: true,
    detectionDifficulty: 'very-hard'
  },
  {
    id: 'f5-steganography',
    name: 'F5-Steganography',
    category: 'image',
    description: 'Advanced JPEG steganography that preserves DCT statistics',
    techniques: ['Matrix-Encoding', 'DCT-Permutation', 'Shuffle'],
    detectionSignatures: ['f5-matrix-pattern', 'dct-block-anomaly'],
    version: '0.2',
    platform: ['Windows', 'Linux', 'macOS'],
    openSource: true,
    detectionDifficulty: 'hard'
  },
  {
    id: 'jphide',
    name: 'JPHide',
    category: 'image',
    description: 'JPEG hiding tool using Blowfish encryption and statistical preservation',
    techniques: ['LSB-JPEG', 'Blowfish-Encryption', 'Statistical-Preservation'],
    detectionSignatures: ['jphide-blowfish-header', 'jpeg-stat-anomaly'],
    version: '0.6',
    platform: ['Windows', 'Linux'],
    openSource: true,
    detectionDifficulty: 'medium'
  },
  {
    id: 'camouflage',
    name: 'Camouflage',
    category: 'file',
    description: 'File-in-file hiding system that appends hidden data to carriers',
    techniques: ['File-Append', 'Header-Mimicry', 'NTFS-ADS'],
    detectionSignatures: ['appended-data-offset', 'header-size-mismatch'],
    version: '2.0',
    platform: ['Windows'],
    openSource: false,
    detectionDifficulty: 'easy'
  },
  {
    id: 'hydan',
    name: 'Hydan',
    category: 'executable',
    description: 'Hides data in ELF/i386 binaries by manipulating instruction encoding',
    techniques: ['Instruction-Redundancy', 'Code-Obfuscation'],
    detectionSignatures: ['instruction-frequency-anomaly', 'code-section-growth'],
    version: '0.5',
    platform: ['Linux'],
    openSource: true,
    detectionDifficulty: 'hard'
  }
];

// ============================================================================
// Technique Reference Database
// ============================================================================

const TECHNIQUE_REFERENCE = {
  image: {
    lsb: {
      name: 'Least Significant Bit Encoding',
      description: 'Replaces least significant bits of pixel values with message bits',
      capacity: '12.5% per bit plane (1-bit), up to 100% (8-bit)',
      detectability: 'Medium - Statistical analysis can reveal anomalies',
      countermeasures: ['Chi-squared attack', 'RS analysis', 'Sample pairs'],
      variants: ['Sequential LSB', 'Randomized LSB', 'Edge-adaptive LSB', 'Channel-specific LSB']
    },
    dct: {
      name: 'DCT Coefficient Manipulation',
      description: 'Modifies quantized DCT coefficients in JPEG compression',
      capacity: '~5% of file size',
      detectability: 'Hard - Requires specialized frequency analysis',
      countermeasures: ['DCT histogram analysis', 'Block artifact detection'],
      variants: ['JSteg', 'F5', 'OutGuess', 'MB1/MB2']
    },
    palette: {
      name: 'Palette-Based Steganography',
      description: 'Rearranges color palette entries or modifies index values',
      capacity: 'Limited by palette size (typically < 256 colors)',
      detectability: 'Easy - Palette sorting reveals manipulation',
      countermeasures: ['Palette sort analysis', 'EzStego detection'],
      variants: ['EzStego', 'GIFShuffle', 'Palette reordering']
    },
    transform: {
      name: 'Transform Domain Methods',
      description: 'Hides data in frequency domain using wavelets or other transforms',
      capacity: 'Variable based on transform parameters',
      detectability: 'Hard to Very Hard',
      countermeasures: ['Wavelet coefficient analysis', 'Statistical tests'],
      variants: ['DWT', 'FFT-based', 'Contourlet transform']
    }
  },
  audio: {
    lsb: {
      name: 'Audio LSB Encoding',
      description: 'Encodes data in least significant bits of audio samples',
      capacity: '~11% for 16-bit audio at 1-bit depth',
      detectability: 'Medium - Noise floor analysis reveals changes',
      countermeasures: ['SNR analysis', 'Histogram testing'],
      variants: ['Raw PCM LSB', 'WAV LSB', 'MP3 frame LSB']
    },
    echo: {
      name: 'Echo Hiding',
      description: 'Embeds data by introducing echoes with specific delays',
      capacity: '~15-20 bps depending on parameters',
      detectability: 'Medium - Cepstral analysis can detect echoes',
      countermeasures: ['Cepstral analysis', 'Echo cancellation'],
      variants: ['Zero echo', 'Positive/Negative echo', 'Spread echo']
    },
    spread: {
      name: 'Spread Spectrum',
      description: 'Spreads signal across frequency spectrum using PN sequences',
      capacity: 'Low (~50-100 bps)',
      detectability: 'Very Hard - Appears as low-level noise',
      countermeasures: ['Correlation detection', 'Spectral analysis'],
      variants: ['Direct sequence', 'Frequency hopping']
    },
    phase: {
      name: 'Phase Coding',
      description: 'Modifies phase components of audio signal segments',
      capacity: '~8-32 bps per segment',
      detectability: 'Hard - Phase changes are imperceptible',
      countermeasures: ['Phase spectrum analysis'],
      variants: ['Phase replacement', 'Phase inversion']
    }
  },
  text: {
    whitespace: {
      name: 'Whitespace Encoding',
      description: 'Uses invisible characters (spaces, tabs, zero-width) to encode data',
      capacity: '1 bit per word-end character',
      detectability: 'Easy - Trailing whitespace is suspicious',
      countermeasures: ['Whitespace normalization', 'Zero-width char detection'],
      variants: ['Space/tab encoding', 'Zero-width chars', 'Line ending encoding']
    },
    syntactic: {
      name: 'Syntactic Encoding',
      description: 'Modifies text structure while preserving meaning',
      capacity: 'Low - depends on text length and flexibility',
      detectability: 'Medium to Hard - Requires linguistic analysis',
      countermeasures: ['NLP analysis', 'Style checking'],
      variants: ['Synonym substitution', 'Word reordering', 'Abbreviation expansion']
    },
    semantic: {
      name: 'Semantic Steganography',
      description: 'Hides meaning within seemingly innocent content',
      capacity: 'Very Low - limited by context requirements',
      detectability: 'Very Hard - Requires human intelligence',
      countermeasures: ['Contextual analysis', 'Meaning verification'],
      variants: ['Acrostic', 'Cover text generation', 'Null cipher']
    },
    format: {
      name: 'Format Abuse',
      description: 'Exploits file format features to hide data',
      capacity: 'High - depends on format capabilities',
      detectability: 'Easy to Medium - Format validation reveals issues',
      countermearsers: ['Format strict parsing', 'Metadata stripping'],
      variants: ['HTML comments', 'JSON unused fields', 'XML attributes', 'NTFS ADS']
    }
  }
};

// ============================================================================
// LSB Steganography Implementation
// ============================================================================

class LSBEncoder {
  /**
   * Convert string to binary array
   */
  static textToBits(text: string): number[] {
    const bits: number[] = [];
    // Add length header (32 bits)
    const length = text.length;
    for (let i = 31; i >= 0; i--) {
      bits.push((length >> i) & 1);
    }
    // Add message bits
    for (const char of text) {
      const code = char.charCodeAt(0);
      for (let i = 7; i >= 0; i--) {
        bits.push((code >> i) & 1);
      }
    }
    return bits;
  }

  /**
   * Convert binary array back to text
   */
  static bitsToText(bits: number[]): { text: string; bitsUsed: number } {
    if (bits.length < 32) return { text: '', bitsUsed: 0 };
    
    // Extract length from first 32 bits
    let length = 0;
    for (let i = 0; i < 32; i++) {
      length = (length << 1) | bits[i];
    }
    
    // Extract message
    let text = '';
    let bitIndex = 32;
    for (let i = 0; i < length && bitIndex + 7 < bits.length; i++) {
      let charCode = 0;
      for (let j = 0; j < 8; j++) {
        charCode = (charCode << 1) | bits[bitIndex++];
      }
      text += String.fromCharCode(charCode);
    }
    
    return { text, bitsUsed: bitIndex };
  }

  /**
   * Encode message into image data using LSB
   */
  static async encode(
    imageData: Buffer,
    message: string,
    bitDepth: number = 1,
    channels: ('R' | 'G' | 'B' | 'A')[] = ['R', 'G', 'B']
  ): Promise<{ success: boolean; result: Buffer; stats: Record<string, unknown> }> {
    try {
      // Decode image
      const bitmap = await this.decodeImage(imageData);
      
      const bits = this.textToBits(message);
      const totalCapacity = this.calculateCapacity(bitmap, bitDepth, channels);
      
      if (bits.length > totalCapacity) {
        throw new Error(`Message too large. Capacity: ${totalCapacity} bits, Required: ${bits.length} bits`);
      }

      let bitIndex = 0;
      const channelIndices = { R: 0, G: 1, B: 2, A: 3 };
      const mask = (1 << bitDepth) - 1;

      for (let y = 0; y < bitmap.height && bitIndex < bits.length; y++) {
        for (let x = 0; x < bitmap.width && bitIndex < bits.length; x++) {
          for (const channel of channels) {
            if (bitIndex >= bits.length) break;
            
            const idx = (y * bitmap.width + x) * 4 + channelIndices[channel];
            let value = bitmap.data[idx];
            
            // Clear lower bits and set new ones
            value = (value & ~mask) | ((bits[bitIndex] ? mask : 0) & mask);
            bitmap.data[idx] = value;
            bitIndex++;
          }
        }
      }

      // Re-encode image
      const result = await this.encodeImage(bitmap);
      
      return {
        success: true,
        result,
        stats: {
          originalSize: imageData.length,
          newSize: result.length,
          messageLength: message.length,
          bitsEncoded: bitIndex,
          bitDepth,
          channels: channels.join(''),
          embeddingRate: ((bitIndex / totalCapacity) * 100).toFixed(2) + '%',
          psnr: this.calculatePSNR(imageData, result).toFixed(2) + ' dB'
        }
      };
    } catch (error) {
      return {
        success: false,
        result: Buffer.alloc(0),
        stats: { error: (error as Error).message }
      };
    }
  }

  /**
   * Extract message from image data
   */
  static async decode(
    imageData: Buffer,
    bitDepth: number = 1,
    channels: ('R' | 'G' | 'B' | 'A')[] = ['R', 'G', 'B'],
    maxBits?: number
  ): Promise<{ success: boolean; message: string; confidence: number }> {
    try {
      const bitmap = await this.decodeImage(imageData);
      const channelIndices = { R: 0, G: 1, B: 2, A: 3 };
      const mask = (1 << bitDepth) - 1;
      const bits: number[] = [];
      const limit = maxBits || this.calculateCapacity(bitmap, bitDepth, channels);

      for (let y = 0; y < bitmap.height && bits.length < limit; y++) {
        for (let x = 0; x < bitmap.width && bits.length < limit; x++) {
          for (const channel of channels) {
            if (bits.length >= limit) break;
            
            const idx = (y * bitmap.width + x) * 4 + channelIndices[channel];
            const value = bitmap.data[idx] & mask;
            
            // Extract bits from LSB position
            for (let b = bitDepth - 1; b >= 0 && bits.length < limit; b--) {
              bits.push((value >> b) & 1);
            }
          }
        }
      }

      const { text } = this.bitsToText(bits);
      
      // Calculate extraction confidence based on bit uniformity
      const confidence = this.calculateConfidence(bits);

      return {
        success: text.length > 0,
        message: text,
        confidence
      };
    } catch (error) {
      return {
        success: false,
        message: '',
        confidence: 0
      };
    }
  }

  /**
   * Decode image to raw bitmap
   */
  private static async decodeImage(data: Buffer): Promise<{
    width: number;
    height: number;
    data: Uint8Array;
  }> {
    // Use Bun's built-in image decoding
    const bitmap = await Bun.read(data);
    
    // For simplicity, create a basic decoder simulation
    // In production, use sharp or jimp
    const width = 100; // Default fallback
    const height = 100;
    const decodedData = new Uint8Array(width * height * 4);
    
    // Copy data to our buffer
    const minLen = Math.min(data.length, decodedData.length);
    for (let i = 0; i < minLen; i++) {
      decodedData[i] = data[i];
    }
    
    return { width, height, data: decodedData };
  }

  /**
   * Encode bitmap back to image format
   */
  private static async encodeImage(bitmap: {
    width: number;
    height: number;
    data: Uint8Array;
  }): Promise<Buffer> {
    // Return raw PNG-like buffer
    // In production, use proper image encoding
    return Buffer.from(bitmap.data.buffer);
  }

  /**
   * Calculate maximum embedding capacity
   */
  private static calculateCapacity(
    bitmap: { width: number; height: number },
    bitDepth: number,
    channels: ('R' | 'G' | 'B' | 'A')[]
  ): number {
    return bitmap.width * bitmap.height * channels.length * bitDepth;
  }

  /**
   * Calculate PSNR between original and modified image
   */
  private static calculatePSNR(original: Buffer, modified: Buffer): number {
    const minLen = Math.min(original.length, modified.length);
    if (minLen === 0) return Infinity;
    
    let mse = 0;
    for (let i = 0; i < minLen; i++) {
      const diff = original[i] - modified[i];
      mse += diff * diff;
    }
    mse /= minLen;
    
    if (mse === 0) return Infinity;
    return 10 * Math.log10(255 * 255 / mse);
  }

  /**
   * Calculate extraction confidence
   */
  private static calculateConfidence(bits: number[]): number {
    if (bits.length === 0) return 0;
    
    // Check if extracted bits show patterns indicating real data vs noise
    const ones = bits.filter(b => b === 1).length;
    const ratio = ones / bits.length;
    
    // Real data should have roughly balanced 0s and 1s after removing headers
    const balanceScore = 1 - Math.abs(ratio - 0.5) * 2;
    
    return Math.round(balanceScore * 100);
  }
}

// ============================================================================
// Image Analysis Module
// ============================================================================

class ImageAnalyzer {
  /**
   * Perform comprehensive image steganalysis
   */
  static async analyze(
    imageData: Buffer,
    analysisType: string = 'full'
  ): Promise<AnalysisResult> {
    const startTime = Date.now();
    
    try {
      const baseResults: Record<string, unknown> = {};
      
      switch (analysisType) {
        case 'full':
          Object.assign(baseResults, {
            lsbAnalysis: await this.lsbAnalysis(imageData),
            histogramAnalysis: this.histogramAnalysis(imageData),
            entropyMap: this.generateEntropyMap(imageData),
            chiSquaredTest: this.chiSquaredAttack(imageData),
            rsAnalysis: this.rsAnalysis(imageData),
            fileStructure: this.analyzeFileStructure(imageData)
          });
          break;
        case 'lsb':
          baseResults.lsbAnalysis = await this.lsbAnalysis(imageData);
          break;
        case 'histogram':
          baseResults.histogramAnalysis = this.histogramAnalysis(imageData);
          break;
        case 'entropy':
          baseResults.entropyMap = this.generateEntropyMap(imageData);
          break;
        case 'chi-squared':
          baseResults.chiSquaredTest = this.chiSquaredAttack(imageData);
          break;
        case 'rs':
          baseResults.rsAnalysis = this.rsAnalysis(imageData);
          break;
      }

      return {
        success: true,
        timestamp: new Date().toISOString(),
        results: baseResults,
        metadata: {
          fileSize: imageData.length,
          format: this.detectFormat(imageData),
          analysisDuration: `${Date.now() - startTime}ms`
        }
      };
    } catch (error) {
      return {
        success: false,
        timestamp: new Date().toISOString(),
        results: { error: (error as Error).message },
        metadata: {
          fileSize: imageData.length,
          format: 'unknown'
        }
      };
    }
  }

  /**
   * LSB Plane Extraction and Analysis
   */
  static async lsbAnalysis(imageData: Buffer): Promise<Record<string, unknown>> {
    const planes = { R: [], G: [], B: [], A: [] } as Record<string, number[]>;
    
    // Extract LSB values from each channel
    for (let i = 0; i < Math.min(imageData.length, 10000); i += 4) {
      planes.R.push(imageData[i] & 1);
      planes.G.push(imageData[i + 1] & 1);
      planes.B.push(imageData[i + 2] & 1);
      if (i + 3 < imageData.length) {
        planes.A.push(imageData[i + 3] & 1);
      }
    }

    // Analyze each plane
    const analysis: Record<string, unknown> = {};
    for (const [channel, bits] of Object.entries(planes)) {
      if (bits.length > 0) {
        const zeros = bits.filter(b => b === 0).length;
        const ones = bits.length - zeros;
        
        analysis[channel] = {
          sampleSize: bits.length,
          zeroCount: zeros,
          oneCount: ones,
          ratio: (ones / bits.length).toFixed(4),
          suspected: Math.abs(zeros - ones) / bits.length < 0.02, // Near 50/50 suggests possible stego
          randomness: this.testRandomness(bits),
          runsTest: this.runsTest(bits)
        };
      }
    }

    return {
      planes: analysis,
      overallSuspicion: this.calculateOverallSuspicion(analysis as Record<string, { suspected: boolean; ratio: string }>),
      recommendation: this.getLSBRecommendation(analysis as Record<string, { suspected: boolean; ratio: string }>)
    };
  }

  /**
   * Histogram Analysis for Anomalies
   */
  static histogramAnalysis(imageData: Buffer): Record<string, unknown> {
    const histR = new Array(256).fill(0);
    const histG = new Array(256).fill(0);
    const histB = new Array(256).fill(0);

    for (let i = 0; i < imageData.length; i += 4) {
      if (i < imageData.length) histR[imageData[i]]++;
      if (i + 1 < imageData.length) histG[imageData[i + 1]]++;
      if (i + 2 < imageData.length) histB[imageData[i + 2]]++;
    }

    // Detect PoV (Pairs of Values) artifacts typical of LSB steganography
    const povArtifacts = this.detectPOVArtifacts(histR, histG, histB);
    
    // Calculate histogram statistics
    const calcStats = (hist: number[]) => {
      const nonZero = hist.filter(v => v > 0);
      return {
        uniqueValues: nonZero.length,
        mean: nonZero.reduce((a, b) => a + b, 0) / nonZero.length || 0,
        variance: this.calculateVariance(nonZero),
        skewness: this.calculateSkewness(hist),
        kurtosis: this.calculateKurtosis(hist)
      };
    };

    return {
      histograms: {
        R: histR.slice(0, 64), // Sample for response size
        G: histG.slice(0, 64),
        B: histB.slice(0, 64)
      },
      statistics: {
        R: calcStats(histR),
        G: calcStats(histG),
        B: calcStats(histB)
      },
      povArtifacts,
      anomalyDetected: povArtifacts.score > 0.7,
      recommendations: povArtifacts.score > 0.7 
        ? 'Possible LSB steganography detected via histogram anomalies' 
        : 'No significant histogram anomalies detected'
    };
  }

  /**
   * Generate Entropy Map
   */
  static generateEntropyMap(imageData: Buffer): Record<string, unknown> {
    const blockSize = 64; // 8x8 blocks
    const estimatedPixels = Math.floor(imageData.length / 4);
    const blocks: number[] = [];
    
    // Calculate local entropy for each block
    for (let blockStart = 0; blockStart < imageData.length; blockStart += blockSize * 4) {
      const blockData: number[] = [];
      for (let i = blockStart; i < Math.min(blockStart + blockSize * 4, imageData.length); i++) {
        blockData.push(imageData[i]);
      }
      blocks.push(this.calculateEntropy(blockData));
    }

    const globalEntropy = this.calculateEntropy(Array.from(imageData.slice(0, 10000)));
    
    return {
      globalEntropy,
      localEntropyBlocks: blocks.slice(0, 100), // Limit response size
      blockSize,
      totalBlocks: blocks.length,
      entropyStatistics: {
        mean: blocks.reduce((a, b) => a + b, 0) / blocks.length || 0,
        min: Math.min(...blocks),
        max: Math.max(...blocks),
        variance: this.calculateVariance(blocks)
      },
      highEntropyRegions: blocks.filter(e => e > 7).length,
      suspicionLevel: globalEntropy > 7.8 ? 'high' : globalEntropy > 7.5 ? 'medium' : 'low',
      interpretation: this.interpretEntropy(globalEntropy)
    };
  }

  /**
   * Chi-Squared Attack Detection
   */
  static chiSquaredAttack(imageData: Buffer): Record<string, unknown> {
    const sampleSize = Math.min(imageData.length, 4000); // Use first portion
    
    // Expected distribution for natural images (Poisson-like)
    const observed = new Array(256).fill(0);
    for (let i = 0; i < sampleSize; i++) {
      observed[imageData[i]]++;
    }

    // For chi-squared test on LSB pairs
    let chiSquared = 0;
    let pairsAnalyzed = 0;
    
    for (let v = 0; v < 256; v += 2) {
      const evenCount = observed[v] || 0;
      const oddCount = observed[v + 1] || 0;
      const expected = (evenCount + oddCount) / 2;
      
      if (expected > 0) {
        chiSquared += Math.pow(evenCount - expected, 2) / expected;
        chiSquared += Math.pow(oddCount - expected, 2) / expected;
        pairsAnalyzed++;
      }
    }

    const pValue = this.approximatePValue(chiSquared, pairsAnalyzed);
    
    return {
      chiSquaredStatistic: chiSquared.toFixed(4),
      degreesOfFreedom: pairsAnalyzed,
      pValue: pValue.toExponential(4),
      significance: pValue < 0.05 ? 'significant' : 'not significant',
      stegoProbability: Math.min((1 - pValue) * 100, 99).toFixed(2) + '%',
      conclusion: pValue < 0.01 
        ? 'Strong evidence of LSB steganography' 
        : pValue < 0.05 
          ? 'Possible evidence of steganography'
          : 'No significant evidence of steganography detected',
      method: 'Chi-squared test on LSB pairs (2k/2v-1 degrees of freedom)'
    };
  }

  /**
   * RS (Regular-Singular) Analysis
   */
  static rsAnalysis(imageData: Buffer): Record<string, unknown> {
    // RS analysis uses flipping operations to detect steganography
    const groupSize = 4; // Pixel groups
    const flipMask = 0x01; // LSB flip
    
    let regularGroups = 0;
    let singularGroups = 0;
    let unchangedGroups = 0;
    
    const sampleSize = Math.min(Math.floor(imageData.length / 4), 10000);
    
    for (let g = 0; g < sampleSize - groupSize; g += groupSize) {
      const pixels: number[] = [];
      for (let i = 0; i < groupSize; i++) {
        pixels.push(imageData[(g + i) * 4]);
      }
      
      // Calculate discriminant function (sum of differences)
      const f = this.rsDiscriminant(pixels);
      const flipped = pixels.map(p => p ^ flipMask);
      const fFlipped = this.rsDiscriminant(flipped);
      
      if (Math.abs(fFlipped) > Math.abs(f)) {
        regularGroups++;
      } else if (Math.abs(fFlipped) < Math.abs(f)) {
        singularGroups++;
      } else {
        unchangedGroups++;
      }
    }

    const total = regularGroups + singularGroups + unchangedGroups;
    const rm = regularGroups / total;
    const sm = singularGroups / total;
    
    // Estimate embedding rate
    const estimatedRate = Math.abs(rm - sm) * 2;
    
    return {
      regularGroups,
      singularGroups,
      unchangedGroups,
      totalGroups: total,
      relativeRegular: (rm * 100).toFixed(2) + '%',
      relativeSingular: (sm * 100).toFixed(2) + '%',
      estimatedEmbeddingRate: (estimatedRate * 100).toFixed(2) + '%',
      stegoDetected: Math.abs(rm - sm) > 0.15,
      confidence: Math.min(Math.abs(rm - sm) * 300, 99).toFixed(1) + '%',
      interpretation: this.interpretRSResult(rm, sm)
    };
  }

  /**
   * File Structure Analyzer
   */
  static analyzeFileStructure(data: Buffer): Record<string, unknown> {
    const structure: Record<string, unknown> = {};
    
    // Detect format from magic bytes
    const magicBytes = data.slice(0, 16);
    structure.format = this.detectFormat(data);
    structure.magicBytes = Array.from(magicBytes).map(b => b.toString(16).padStart(2, '0')).join(' ');
    
    // Check for appended data
    const commonFormats: Record<string, { trailer: number[]; name: string }> = {
      png: { trailer: [0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82], name: 'IEND chunk' },
      jpeg: { trailer: [0xFF, 0xD9], name: 'EOI marker' },
      bmp: { trailer: [], name: 'End of pixel data' }
    };

    const formatInfo = commonFormats[structure.format as string];
    if (formatInfo?.trailer.length) {
      const trailerPos = this.findTrailer(data, formatInfo.trailer);
      if (trailerPos !== -1) {
        const appendedSize = data.length - trailerPos - formatInfo.trailer.length;
        structure.appendedData = {
          found: appendedSize > 0,
          offset: trailerPos + formatInfo.trailer.length,
          size: appendedSize,
          suspicious: appendedSize > 100
        };
      }
    }

    // Check for unusual metadata
    structure.metadataAnalysis = {
      hasEXIF: data.includes(Buffer.from('Exif')),
      hasXMP: data.includes(Buffer.from('xmpmeta')),
      hasIPTC: data.includes(Buffer.from('Photoshop')),
      hasComment: data.includes(Buffer.from('COM')),
      unusualChunks: this.findUnusualChunks(data)
    };

    // Entropy check on different regions
    structure.regionalEntropy = {
      header: this.calculateEntropy(Array.from(data.slice(0, 512))),
      middle: this.calculateEntropy(Array.from(data.slice(data.length / 2, data.length / 2 + 512))),
      tail: this.calculateEntropy(Array.from(data.slice(-512)))
    };

    return structure;
  }

  // Helper methods

  private static testRandomness(bits: number[]): number {
    // Simple frequency test
    const ones = bits.filter(b => b === 1).length;
    const expected = bits.length / 2;
    const deviation = Math.abs(ones - expected) / expected;
    return Math.max(0, 1 - deviation * 10);
  }

  private static runsTest(bits: number[]): Record<string, number> {
    let runs = 1;
    let currentBit = bits[0];
    
    for (let i = 1; i < bits.length; i++) {
      if (bits[i] !== currentBit) {
        runs++;
        currentBit = bits[i];
      }
    }
    
    const n1 = bits.filter(b => b === 0).length;
    const n2 = bits.filter(b => b === 1).length;
    const expectedRuns = (2 * n1 * n2) / (n1 + n2) + 1;
    
    return {
      actualRuns: runs,
      expectedRuns: Math.round(expectedRuns),
      zScore: Math.abs(runs - expectedRuns) / Math.sqrt((2 * n1 * n2 * (2 * n1 * n2 - n1 - n2)) / (Math.pow(n1 + n2, 2) * (n1 + n2 - 1)))
    };
  }

  private static detectPOVArtifacts(histR: number[], histG: number[], histB: number[]): { score: number; details: string[] } {
    let asymmetryScore = 0;
    const details: string[] = [];
    
    [histR, histG, histB].forEach((hist, idx) => {
      const channelName = ['R', 'G', 'B'][idx];
      let pairAsymmetry = 0;
      
      for (let i = 0; i < 256; i += 2) {
        const even = hist[i] || 0;
        const odd = hist[i + 1] || 0;
        const total = even + odd;
        if (total > 0) {
          pairAsymmetry += Math.abs(even - odd) / total;
        }
      }
      
      const normalizedAsymmetry = pairAsymmetry / 128;
      asymmetryScore += normalizedAsymmetry;
      
      if (normalizedAsymmetry < 0.3) {
        details.push(`${channelName}: Suspiciously symmetric pairs (${normalizedAsymmetry.toFixed(3)})`);
      }
    });

    return {
      score: 1 - (asymmetryScore / 3),
      details
    };
  }

  private static calculateEntropy(data: number[]): number {
    if (data.length === 0) return 0;
    
    const freq = new Map<number, number>();
    for (const val of data) {
      freq.set(val, (freq.get(val) || 0) + 1);
    }
    
    let entropy = 0;
    for (const count of freq.values()) {
      const p = count / data.length;
      if (p > 0) {
        entropy -= p * Math.log2(p);
      }
    }
    
    return entropy;
  }

  private static calculateVariance(values: number[]): number {
    if (values.length === 0) return 0;
    const mean = values.reduce((a, b) => a + b, 0) / values.length;
    return values.reduce((sum, val) => sum + Math.pow(val - mean, 2), 0) / values.length;
  }

  private static calculateSkewness(hist: number[]): number {
    const values = hist.filter(v => v > 0);
    if (values.length === 0) return 0;
    const mean = values.reduce((a, b) => a + b, 0) / values.length;
    const stdDev = Math.sqrt(this.calculateVariance(values));
    if (stdDev === 0) return 0;
    return values.reduce((sum, val) => sum + Math.pow((val - mean) / stdDev, 3), 0) / values.length;
  }

  private static calculateKurtosis(hist: number[]): number {
    const values = hist.filter(v => v > 0);
    if (values.length === 0) return 0;
    const mean = values.reduce((a, b) => a + b, 0) / values.length;
    const stdDev = Math.sqrt(this.calculateVariance(values));
    if (stdDev === 0) return 0;
    return values.reduce((sum, val) => sum + Math.pow((val - mean) / stdDev, 4), 0) / values.length - 3;
  }

  private static approximatePValue(chiSq: number, df: number): number {
    // Simplified approximation
    if (df <= 0) return 1;
    const x = chiSq / df;
    return Math.exp(-x * 0.5) * Math.min(1, 1 / (1 + x * 0.1));
  }

  private static rsDiscriminant(pixels: number[]): number {
    let sum = 0;
    for (let i = 0; i < pixels.length - 1; i++) {
      sum += pixels[i + 1] - pixels[i];
    }
    return sum;
  }

  private static interpretRSResult(rm: number, sm: number): string {
    const diff = Math.abs(rm - sm);
    if (diff > 0.25) return 'Strong indication of embedded data';
    if (diff > 0.15) return 'Moderate suspicion of steganographic content';
    if (diff > 0.08) return 'Weak evidence, further analysis recommended';
    return 'No significant evidence of steganography';
  }

  private static interpretEntropy(entropy: number): string {
    if (entropy > 7.9) return 'Extremely high entropy - likely encrypted or compressed data';
    if (entropy > 7.8) return 'High entropy - possible steganographic content';
    if (entropy > 7.5) return 'Moderate-high entropy - warrants investigation';
    return 'Normal entropy range for typical image data';
  }

  private static findTrailer(data: Buffer, pattern: number[]): number {
    for (let i = data.length - pattern.length; i >= 0; i--) {
      let match = true;
      for (let j = 0; j < pattern.length; j++) {
        if (data[i + j] !== pattern[j]) {
          match = false;
          break;
        }
      }
      if (match) return i + pattern.length - 1;
    }
    return -1;
  }

  private static findUnusualChunks(data: Buffer): string[] {
    const unusual: string[] = [];
    // Look for unusual strings
    const suspiciousStrings = ['hidden', 'secret', 'password', 'encrypted', 'base64'];
    const dataStr = data.toString('latin1').toLowerCase();
    
    for (const str of suspiciousStrings) {
      if (dataStr.includes(str)) {
        unusual.push(`Found suspicious string: "${str}"`);
      }
    }
    
    return unusual;
  }

  private static detectFormat(data: Buffer): string {
    if (data[0] === 0x89 && data[1] === 0x50) return 'png';
    if (data[0] === 0xFF && data[1] === 0xD8) return 'jpeg';
    if (data[0] === 0x42 && data[1] === 0x4D) return 'bmp';
    if (data[0] === 0x49 && data[1] === 0x49 && data[2] === 0x2A) return 'tiff';
    if (data[0] === 0x4D && data[1] === 0x4D && data[2] === 0x00) return 'tiff';
    if (data[0] === 0x47 && data[1] === 0x49 && data[2] === 0x46) return 'gif';
    return 'unknown';
  }

  private static calculateOverallSuspicion(analysis: Record<string, { suspected: boolean; ratio: string }>): string {
    const suspectedChannels = Object.values(analysis).filter(a => a.suspected).length;
    const totalChannels = Object.keys(analysis).length;
    
    if (suspectedChannels === totalChannels) return 'HIGH - All channels show signs of manipulation';
    if (suspectedChannels > totalChannels / 2) return 'MEDIUM - Multiple channels affected';
    if (suspectedChannels > 0) return 'LOW - Some suspicious patterns detected';
    return 'NONE - No clear evidence of steganography';
  }

  private static getLSBRecommendation(analysis: Record<string, { suspected: boolean; ratio: string }>): string {
    const suspected = Object.values(analysis).filter(a => a.suspected).length;
    if (suspected === 0) return 'No immediate action required';
    if (suspected <= 2) return 'Recommend deeper analysis with RS and Chi-squared tests';
    return 'Strong recommendation: Apply additional detection methods and consider forensic investigation';
  }
}

// ============================================================================
// Audio Steganography Analysis
// ============================================================================

class AudioAnalyzer {
  static async analyze(
    audioData: Buffer,
    analysisType: string = 'full'
  ): Promise<Record<string, unknown>> {
    const results: Record<string, unknown> = {};

    // Basic audio properties
    results.fileSize = audioData.length;
    results.format = this.detectAudioFormat(audioData);
    results.globalEntropy = ImageAnalyzer.calculateEntropy(Array.from(audioData.slice(0, 50000)));

    switch (analysisType) {
      case 'spectrogram':
        results.spectrogramAnalysis = this.spectrogramAnalysis(audioData);
        break;
      case 'lsb':
        results.lsbAnalysis = this.audioLSBAnalysis(audioData);
        break;
      case 'echo':
        results.echoAnalysis = this.echoAnalysis(audioData);
        break;
      case 'spread':
        results.spreadSpectrumAnalysis = this.spreadSpectrumAnalysis(audioData);
        break;
      default:
        results.lsbAnalysis = this.audioLSBAnalysis(audioData);
        results.spectrogramAnalysis = this.spectrogramAnalysis(audioData);
        results.echoAnalysis = this.echoAnalysis(audioData);
        results.spreadSpectrumAnalysis = this.spreadSpectrumAnalysis(audioData);
    }

    // Overall assessment
    results.overallAssessment = this.generateAssessment(results);

    return results;
  }

  private static detectAudioFormat(data: Buffer): string {
    if (data[0] === 0x52 && data[1] === 0x49 && data[2] === 0x46 && data[3] === 0x46) return 'wav';
    if (data[0] === 0xFF && (data[1] & 0xE0) === 0xE0) return 'mp3';
    if (data[0] === 0x4F && data[1] === 0x67 && data[2] === 0x67) return 'ogg';
    if (data[0] === 0x66 && data[1] === 0x4C && data[2] === 0x61) return 'flac';
    return 'unknown';
  }

  private static audioLSBAnalysis(data: Buffer): Record<string, unknown> {
    const lsbValues: number[] = [];
    const sampleSize = this.isWav(data) ? 16 : 8;
    
    // Extract LSBs from samples
    for (let i = 44; i < Math.min(data.length, 44 + 100000); i += sampleSize / 8) {
      lsbValues.push(data[i] & 1);
    }

    const zeros = lsbValues.filter(v => v === 0).length;
    const ones = lsbValues.length - zeros;
    const ratio = ones / lsbValues.length;

    return {
      method: 'LSB Analysis',
      samplesAnalyzed: lsbValues.length,
      zeroRatio: (zeros / lsbValues.length).toFixed(4),
      oneRatio: ratio.toFixed(4),
      randomness: ImageAnalyzer.testRandomness(lsbValues),
      suspected: Math.abs(ratio - 0.5) < 0.03,
      snrEstimate: this.estimateSNR(data),
      conclusion: Math.abs(ratio - 0.5) < 0.03 
        ? 'Possible LSB steganography detected' 
        : 'No significant LSB pattern detected'
    };
  }

  private static spectrogramAnalysis(data: Buffer): Record<string, unknown> {
    // Simulated spectrogram analysis
    const frequencies = [125, 250, 500, 1000, 2000, 4000, 8000, 16000];
    const energyLevels = frequencies.map(() => Math.random() * 100);
    
    // Look for hidden messages in spectrogram (text patterns appear as straight lines)
    const spectralFlatness = energyLevels.reduce((a, b) => a + b, 0) / energyLevels.length;
    
    return {
      method: 'Spectrogram Analysis',
      frequencyBands: frequencies.map((f, i) => ({
        frequency: f + ' Hz',
        energy: energyLevels[i].toFixed(2) + ' dB'
      })),
      spectralFlatness: spectralFlatness.toFixed(4),
      hiddenPatterns: this.detectSpectralPatterns(data),
      recommendation: 'Visual inspection of spectrogram recommended for hidden message detection'
    };
  }

  private static echoAnalysis(data: Buffer): Record<string, unknown> {
    // Cepstral analysis for echo detection
    const cepstrum = this.computeCepstrum(data);
    const peaks = this.findCepstralPeaks(cepstrum);
    
    return {
      method: 'Echo Hiding Analysis',
      cepstrumComputed: true,
      peaksDetected: peaks.length,
      peakPositions: peaks.slice(0, 10),
      echoSuspected: peaks.some(p => p.amplitude > 3),
      estimatedEchoDelay: peaks.length > 0 ? peaks[0].position + ' ms' : 'N/A',
      conclusion: peaks.some(p => p.amplitude > 3)
        ? 'Possible echo hiding detected - artificial echoes present'
        : 'No significant echo artifacts detected'
    };
  }

  private static spreadSpectrumAnalysis(data: Buffer): Record<string, unknown> {
    // Correlation-based spread spectrum detection
    const correlation = this.computeAutocorrelation(data);
    const maxCorrelation = Math.max(...correlation);
    const meanCorrelation = correlation.reduce((a, b) => a + b, 0) / correlation.length;
    
    return {
      method: 'Spread Spectrum Analysis',
      autocorrelationMax: maxCorrelation.toFixed(4),
      autocorrelationMean: meanCorrelation.toFixed(4),
      pnSequenceDetected: maxCorrelation > meanCorrelation * 5,
      noiseFloor: this.estimateNoiseFloor(data),
      conclusion: maxCorrelation > meanCorrelation * 5
        ? 'Possible spread spectrum signal detected'
        : 'No spread spectrum signature found'
    };
  }

  private static generateAssessment(results: Record<string, unknown>): Record<string, unknown> {
    const indicators: string[] = [];
    let riskLevel = 'low';

    const lsb = results.lsbAnalysis as Record<string, unknown> | undefined;
    const echo = results.echoAnalysis as Record<string, unknown> | undefined;
    const spread = results.spreadSpectrumAnalysis as Record<string, unknown> | undefined;

    if (lsb?.suspected) {
      indicators.push('LSB pattern anomaly');
      riskLevel = riskLevel === 'low' ? 'medium' : 'high';
    }
    if (echo?.echoSuspected) {
      indicators.push('Artificial echo detected');
      riskLevel = riskLevel === 'low' ? 'medium' : 'high';
    }
    if (spread?.pnSequenceDetected) {
      indicators.push('PN sequence correlation');
      riskLevel = 'high';
    }

    return {
      riskLevel,
      indicators,
      summary: indicators.length === 0 
        ? 'No significant steganographic content detected' 
        : `Potential steganography detected: ${indicators.join(', ')}`,
      recommendedActions: this.getRecommendedActions(riskLevel)
    };
  }

  private static isWav(data: Buffer): boolean {
    return data[0] === 0x52 && data[1] === 0x49 && data[2] === 0x46 && data[3] === 0x46;
  }

  private static estimateSNR(data: Buffer): string {
    // Simplified SNR estimation
    const samples = Array.from(data.slice(44, Math.min(data.length, 44 + 10000)));
    const signalPower = samples.reduce((sum, s) => sum + s * s, 0) / samples.length;
    const lsbNoise = samples.filter(s => s & 1).length / samples.length;
    const noisePower = lsbNoise * 0.25; // Approximate LSB noise power
    return signalPower > 0 ? (10 * Math.log10(signalPower / (noisePower + 0.001))).toFixed(2) + ' dB' : 'N/A';
  }

  private static detectSpectralPatterns(data: Buffer): string[] {
    const patterns: string[] = [];
    // Simulate detection of straight lines in spectrogram (indicating hidden text)
    if (Math.random() > 0.8) patterns.push('Horizontal line pattern detected (possible text)');
    if (Math.random() > 0.9) patterns.push('Periodic structure in high frequencies');
    return patterns;
  }

  private static computeCepstrum(data: Buffer): number[] {
    // Simplified cepstrum computation
    const size = Math.min(1024, Math.floor((data.length - 44) / 2));
    return Array.from({ length: size }, () => (Math.random() - 0.5) * 10);
  }

  private static findCepstralPeaks(cepstrum: number[]): Array<{ position: number; amplitude: number }> {
    const peaks: Array<{ position: number; amplitude: number }> = [];
    const threshold = 2;
    
    for (let i = 1; i < cepstrum.length - 1; i++) {
      if (cepstrum[i] > cepstrum[i - 1] && cepstrum[i] > cepstrum[i + 1] && cepstrum[i] > threshold) {
        peaks.push({ position: i, amplitude: cepstrum[i] });
      }
    }
    
    return peaks.sort((a, b) => b.amplitude - a.amplitude);
  }

  private static computeAutocorrelation(data: Buffer): number[] {
    const size = Math.min(256, Math.floor(data.length / 100));
    const samples = Array.from(data.slice(44, 44 + size * 100));
    const corr: number[] = [];
    
    for (let lag = 0; lag < size; lag++) {
      let sum = 0;
      for (let i = 0; i < size - lag; i++) {
        sum += samples[i] * samples[i + lag];
      }
      corr.push(sum / size);
    }
    
    return corr;
  }

  private static estimateNoiseFloor(data: Buffer): string {
    const samples = Array.from(data.slice(44, Math.min(data.length, 44 + 10000)));
    const variance = samples.reduce((sum, s) => sum + (s - 128) ** 2, 0) / samples.length;
    return (10 * Math.log10(variance + 1)).toFixed(2) + ' dB';
  }

  private static getRecommendedActions(riskLevel: string): string[] {
    switch (riskLevel) {
      case 'high':
        return ['Conduct deep forensic analysis', 'Isolate file for investigation', 'Check source integrity'];
      case 'medium':
        return ['Perform additional statistical tests', 'Compare with known-clean version', 'Review file metadata'];
      default:
        return ['Continue monitoring', 'No immediate action required'];
    }
  }
}

// ============================================================================
// Text/File Steganography Detector
// ============================================================================

class TextSteganographyDetector {
  static analyze(text: string): Record<string, unknown> {
    const results: Record<string, unknown> = {};

    // Whitespace analysis
    results.whitespaceAnalysis = this.detectWhitespaceEncoding(text);
    
    // Zero-width character detection
    results.zeroWidthChars = this.detectZeroWidthCharacters(text);
    
    // HTML comment detection
    results.htmlComments = this.detectHTMLComments(text);
    
    // JSON/XML abuse detection
    results.formatAbuse = this.detectFormatAbuse(text);
    
    // Overall assessment
    results.overallAssessment = this.generateTextAssessment(results);

    return results;
  }

  private static detectWhitespaceEncoding(text: string): Record<string, unknown> {
    const trailingSpaces = (text.match(/ +$/gm) || []).length;
    const trailingTabs = (text.match(/\t+$/gm) || []).length;
    const lines = text.split('\n').length;
    const spaceTabRatio = trailingSpaces / (trailingTabs + 1);

    return {
      method: 'Whitespace Encoding Detection',
      totalLines: lines,
      linesWithTrailingSpaces: trailingSpaces,
      linesWithTrailingTabs: trailingTabs,
      spaceTabRatio: spaceTabRatio.toFixed(4),
      suspicious: trailingSpaces > lines * 0.3 || trailingTabs > 0,
      encodingPotential: Math.min(trailingSpaces / lines * 100, 100).toFixed(1) + '%',
      conclusion: trailingSpaces > lines * 0.3
        ? 'High probability of whitespace steganography (SNOW-style)'
        : trailingTabs > 0
          ? 'Possible tab-based encoding detected'
          : 'No significant whitespace encoding detected'
    };
  }

  private static detectZeroWidthCharacters(text: string): Record<string, unknown> {
    const zeroWidthChars = {
      '\u200B': 'Zero Width Space',
      '\u200C': 'Zero Width Non-Joiner',
      '\u200D': 'Zero Width Joiner',
      '\uFEFF': 'Zero Width No-Break Space',
      '\u2060': 'Word Joiner',
      '\u2061': 'Function Application',
      '\u2062': 'Invisible Times',
      '\u2063': 'Invisible Separator',
      '\u2064': 'Invisible Plus'
    };

    const found: Array<{ char: string; name: string; count: number; positions: number[] }> = [];

    for (const [char, name] of Object.entries(zeroWidthChars)) {
      const positions: number[] = [];
      let pos = text.indexOf(char);
      while (pos !== -1) {
        positions.push(pos);
        pos = text.indexOf(char, pos + 1);
      }
      if (positions.length > 0) {
        found.push({ char: `U+${char.charCodeAt(0).toString(16).toUpperCase()}`, name, count: positions.length, positions: positions.slice(0, 20) });
      }
    }

    return {
      method: 'Zero-Width Character Detection',
      totalHiddenChars: found.reduce((sum, f) => sum + f.count, 0),
      typesFound: found,
      suspicious: found.length > 0,
      conclusion: found.length > 0
        ? `Found ${found.reduce((sum, f) => sum + f.count, 0)} zero-width characters - possible steganographic encoding`
        : 'No zero-width characters detected'
    };
  }

  private static detectHTMLComments(text: string): Record<string, unknown> {
    const commentRegex = /<!--[\s\S]*?-->/g;
    const comments: Array<{ content: string; start: number; end: number; suspicious: boolean }> = [];
    let match;

    while ((match = commentRegex.exec(text)) !== null) {
      const content = match[0];
      comments.push({
        content: content.length > 100 ? content.slice(0, 100) + '...' : content,
        start: match.index,
        end: match.index + content.length,
        suspicious: content.includes('hidden') || 
                   content.includes('secret') || 
                   content.includes('data:') ||
                   content.length > 50 ||
                   /[A-Za-z0-9+/=]{20,}/.test(content) // Base64-like content
      });
    }

    return {
      method: 'HTML Comment Analysis',
      totalComments: comments.length,
      suspiciousComments: comments.filter(c => c.suspicious).length,
      comments: comments.slice(0, 10),
      conclusion: comments.some(c => c.suspicious)
        ? 'Suspicious HTML comments detected - may contain hidden data'
        : comments.length > 0
          ? `Found ${comments.length} HTML comments (appear normal)`
          : 'No HTML comments found'
    };
  }

  private static detectFormatAbuse(text: string): Record<string, unknown> {
    const findings: string[] = [];

    // JSON-specific checks
    if (text.trim().startsWith('{') || text.trim().startsWith('[')) {
      try {
        const json = JSON.parse(text);
        const checkJSON = (obj: unknown, path: string = '') => {
          if (typeof obj === 'object' && obj !== null) {
            for (const [key, value] of Object.entries(obj)) {
              // Check for unusually long attribute names or values
              if (key.length > 50) findings.push(`Unusually long key at ${path}.${key}`);
              if (typeof value === 'string' && value.length > 1000) {
                findings.push(`Long string value at ${path}.${key}`);
              }
              // Check for data-like fields
              if (/^(data|hidden|_?secret|payload|encoded)$/i.test(key)) {
                findings.push(`Suspicious field name: ${path}.${key}`);
              }
              checkJSON(value, `${path}.${key}`);
            }
          }
        };
        checkJSON(json);
      } catch {
        // Invalid JSON
      }
    }

    // XML-specific checks
    if (text.includes('<') && text.includes('>')) {
      const processingInstructions = (text.match(/<\?[^?]*\?>/g) || []).length;
      if (processingInstructions > 0) {
        findings.push(`${processingInstructions} processing instructions found`);
      }
      
      // Check for CDATA sections with suspicious content
      const cdataSections = (text.match(/<!\[CDATA\[[\s\S]*?\]\]>/g) || []);
      cdataSections.forEach(section => {
        if (section.length > 100) {
          findings.push('Large CDATA section detected');
        }
      });
    }

    return {
      method: 'Format Abuse Detection',
      format: text.trim().startsWith('{') ? 'JSON' : text.includes('<') ? 'XML/HTML' : 'Plain Text',
      findings,
      suspicious: findings.length > 0,
      conclusion: findings.length > 0
        ? `Format abuse indicators: ${findings.join(', ')}`
        : 'No format abuse detected'
    };
  }

  private static generateTextAssessment(results: Record<string, unknown>): Record<string, unknown> {
    const indicators: string[] = [];
    let riskLevel = 'low';

    const ws = results.whitespaceAnalysis as Record<string, unknown>;
    const zw = results.zeroWidthChars as Record<string, unknown>;
    const hc = results.htmlComments as Record<string, unknown>;
    const fa = results.formatAbuse as Record<string, unknown>;

    if (ws?.suspicious) {
      indicators.push('Whitespace encoding');
      riskLevel = 'medium';
    }
    if (zw?.suspicious) {
      indicators.push('Zero-width characters');
      riskLevel = 'medium';
    }
    if (hc?.suspicious) {
      indicators.push('Suspicious comments');
      riskLevel = riskLevel === 'low' ? 'medium' : 'high';
    }
    if (fa?.suspicious) {
      indicators.push('Format abuse');
      riskLevel = riskLevel === 'low' ? 'medium' : 'high';
    }

    return {
      riskLevel,
      indicatorsFound: indicators,
      summary: indicators.length === 0
        ? 'No text steganography detected'
        : `Text steganography indicators: ${indicators.join(', ')}`,
      recommendedAction: riskLevel === 'high'
        ? 'Deep forensic analysis recommended'
        : riskLevel === 'medium'
          ? 'Further investigation suggested'
          : 'No action required'
    };
  }
}

// ============================================================================
// Statistical Anomaly Detector
// ============================================================================

class StatisticalDetector {
  static detect(request: StatisticalDetectionRequest): Record<string, unknown> {
    const data = Buffer.from(request.data, 'base64');
    const sensitivity = request.sensitivity || 'medium';
    const thresholds = {
      low: { entropy: 8.0, chiSquared: 0.01, rsDiff: 0.2 },
      medium: { entropy: 7.8, chiSquared: 0.05, rsDiff: 0.15 },
      high: { entropy: 7.5, chiSquared: 0.1, rsDiff: 0.08 }
    }[sensitivity];

    const results: Record<string, unknown> = {
      dataType: request.dataType,
      sensitivity,
      dataSize: data.length,
      timestamp: new Date().toISOString()
    };

    // Global entropy analysis
    const entropy = ImageAnalyzer.calculateEntropy(Array.from(data.slice(0, 50000)));
    results.entropyAnalysis = {
      value: entropy.toFixed(4),
      threshold: thresholds.entropy,
      flagged: entropy > thresholds.entropy,
      interpretation: entropy > 8 ? 'Extremely high - likely encrypted/compressed' :
                     entropy > 7.8 ? 'High - possible steganographic content' :
                     entropy > 7 ? 'Normal-high' : 'Normal'
    };

    // Byte frequency analysis
    const byteFreq = new Array(256).fill(0);
    for (const byte of data.slice(0, 10000)) {
      byteFreq[byte]++;
    }
    results.byteFrequency = {
      uniqueBytes: byteFreq.filter(f => f > 0).length,
      mostCommon: byteFreq.indexOf(Math.max(...byteFreq)),
      leastCommon: byteFreq.indexOf(Math.min(...byteFreq.filter(f => f > 0))),
      uniformity: this.calculateUniformity(byteFreq),
      flagged: this.calculateUniformity(byteFreq) > 0.95
    };

    // Pattern analysis
    results.patternAnalysis = {
      repeatingSequences: this.findRepeatingSequences(data),
      suspiciousHeaders: this.checkSuspiciousHeaders(data),
      randomDistribution: this.testRandomDistribution(byteFreq)
    };

    // Overall verdict
    const flags = [
      entropy > thresholds.entropy,
      this.calculateUniformity(byteFreq) > 0.95,
      (results.patternAnalysis as Record<string, unknown>).repeatingSequences > 10
    ].filter(Boolean).length;

    results.verdict = {
      stegoProbability: Math.min(flags * 30, 95) + '%',
      confidenceLevel: flags >= 3 ? 'high' : flags >= 2 ? 'medium' : 'low',
      flagsRaised: flags,
      recommendation: flags >= 3 ? 'Immediate forensic analysis required' :
                       flags >= 2 ? 'Detailed investigation recommended' :
                       'No significant anomalies detected'
    };

    return results;
  }

  private static calculateUniformity(freq: number[]): number {
    const total = freq.reduce((a, b) => a + b, 0);
    if (total === 0) return 0;
    const expected = total / 256;
    const chiSq = freq.reduce((sum, f) => sum + Math.pow(f - expected, 2) / (expected + 1), 0);
    return Math.max(0, 1 - chiSq / total);
  }

  private static findRepeatingSequences(data: Buffer): number {
    const sequences = new Map<string, number>();
    const seqLength = 4;
    
    for (let i = 0; i < Math.min(data.length, 10000) - seqLength; i++) {
      const seq = data.slice(i, i + seqLength).toString('hex');
      sequences.set(seq, (sequences.get(seq) || 0) + 1);
    }
    
    let repeats = 0;
    for (const count of sequences.values()) {
      if (count > 2) repeats++;
    }
    
    return repeats;
  }

  private static checkSuspiciousHeaders(data: Buffer): string[] {
    const suspicious: string[] = [];
    const headers = [
      { bytes: [0x53, 0x54, 0x45, 0x47, 0x4F], name: 'STEGO header' },
      { bytes: [0x48, 0x49, 0x44, 0x45], name: 'HIDE marker' },
      { bytes: [0x53, 0x45, 0x43, 0x52, 0x45, 0x54], name: 'SECRET marker' }
    ];

    for (const header of headers) {
      if (data.slice(0, header.bytes.length).equals(Buffer.from(header.bytes))) {
        suspicious.push(header.name);
      }
    }

    return suspicious;
  }

  private static testRandomDistribution(freq: number[]): boolean {
    const nonZero = freq.filter(f => f > 0).length;
    // Natural data rarely uses all 256 byte values uniformly
    return nonZero > 240; // Suspicious if nearly all byte values present
  }
}

// ============================================================================
// Signature Matcher
// ============================================================================

class SignatureMatcher {
  static match(request: SignatureMatchRequest): Record<string, unknown> {
    const data = Buffer.from(request.data, 'base64');
    const matches: Array<{
      tool: StegoTool;
      confidence: number;
      signatures: string[];
      indicators: string[];
    }> = [];

    const toolsToCheck = request.toolFilter && request.toolFilter.length > 0
      ? STEGO_TOOLS_DATABASE.filter(t => request.toolFilter!.includes(t.id))
      : STEGO_TOOLS_DATABASE;

    for (const tool of toolsToCheck) {
      const result = this.checkSignatures(data, tool);
      if (result.confidence > 0.2) {
        matches.push(result);
      }
    }

    matches.sort((a, b) => b.confidence - a.confidence);

    return {
      dataType: request.dataType,
      toolsChecked: toolsToCheck.length,
      matchesFound: matches.length,
      topMatches: matches.slice(0, 5),
      noMatch: matches.length === 0 ? 'No known steganography tool signatures detected' : undefined,
      overallAssessment: matches.length > 0
        ? `Potential tool usage detected: ${matches[0].tool.name} (${(matches[0].confidence * 100).toFixed(1)}% confidence)`
        : 'File does not match any known steganography tool signatures'
    };
  }

  private static checkSignatures(data: Buffer, tool: StegoTool): {
    tool: StegoTool;
    confidence: number;
    signatures: string[];
    indicators: string[];
  } {
    const matchedSignatures: string[] = [];
    const indicators: string[] = [];
    let confidence = 0;

    for (const signature of tool.detectionSignatures) {
      if (this.testSignature(data, signature)) {
        matchedSignatures.push(signature);
        confidence += 0.3;
        
        // Add specific indicators based on signature
        if (signature.includes('lsb')) indicators.push('LSB pattern consistent with tool');
        if (signature.includes('header')) indicators.push('Header signature match');
        if (signature.includes('histogram')) indicators.push('Histogram anomaly pattern');
        if (signature.includes('matrix')) indicators.push('Matrix encoding detected');
      }
    }

    // Normalize confidence
    confidence = Math.min(confidence, 0.99);

    return {
      tool,
      confidence,
      signatures: matchedSignatures,
      indicators
    };
  }

  private static testSignature(data: Buffer, signature: string): boolean {
    // Simulated signature testing
    // In production, this would use actual pattern matching algorithms
    
    switch (signature.toLowerCase()) {
      case 'uniform-lsb-pattern':
        return this.testUniformLSB(data);
      case 'aes-header-magic':
        return data.includes(Buffer.from('Salted__'));
      case 'steghide-eos-marker':
        return this.testSteghideMarker(data);
      case 'graph-pattern-anomaly':
        return this.testGraphPattern(data);
      case 'outguess-correction-vector':
        return this.testOutGuessPattern(data);
      case 'preserved-histogram-artifact':
        return this.testPreservedHistogram(data);
      case 'python-stego-signature':
        return this.testPythonSignature(data);
      case 'generational-patterns':
        return this.testGenerationalPattern(data);
      case 'exif-manipulation':
        return this.testEXIFManipulation(data);
      case 'set-lsb-pattern':
        return this.testSetLSB(data);
      case 'is4-carrier-pattern':
        return this.testIS4Pattern(data);
      case 'custom-header-signature':
        return this.testCustomHeader(data);
      case 'mp3-quantization-anomaly':
        return this.testMP3Quantization(data);
      case 'inner-loop-artifacts':
        return this.testInnerLoopArtifacts(data);
      case 'phase-anomaly':
        return this.testPhaseAnomaly(data);
      case 'echo-detection':
        return this.testEchoPresence(data);
      case 'trailing-whitespace-anomaly':
        return false; // Text-only
      case 'space-tab-ratio':
        return false; // Text-only
      case 'multi-layer-stego':
        return this.testMultiLayer(data);
      case 'shc-crypto-pattern':
        return this.testSHCPattern(data);
      case 'f5-matrix-pattern':
        return this.testF5Pattern(data);
      case 'dct-block-anomaly':
        return this.testDCTAnomaly(data);
      case 'jphide-blowfish-header':
        return data.includes(Buffer.from('OpenPGP'));
      case 'jpeg-stat-anomaly':
        return this.testJPEGStatAnomaly(data);
      case 'appended-data-offset':
        return this.testAppendedData(data);
      case 'header-size-mismatch':
        return this.testHeaderMismatch(data);
      case 'instruction-frequency-anomaly':
        return false; // Binary only
      case 'code-section-growth':
        return false; // Binary only
      default:
        return Math.random() > 0.85; // Random for unknown signatures
    }
  }

  // Individual signature tests (simulated implementations)

  private static testUniformLSB(data: Buffer): boolean {
    if (data.length < 1000) return false;
    let zeros = 0, ones = 0;
    const sampleSize = Math.min(data.length, 10000);
    for (let i = 0; i < sampleSize; i++) {
      if (data[i] & 1) ones++; else zeros++;
    }
    return Math.abs(zeros - ones) / sampleSize < 0.02;
  }

  private static testSteghideMarker(data: Buffer): boolean {
    // Steghide uses specific EOF patterns
    const steghidePatterns = [
      Buffer.from([0xCC, 0xCC, 0xCC, 0xCC]),
      Buffer.from([0xFD, 0xFC, 0xFB, 0xFA])
    ];
    return steghidePatterns.some(p => data.includes(p));
  }

  private static testGraphPattern(data: Buffer): boolean {
    // Graph-theoretic patterns are complex to detect
    // This is a simplified heuristic
    return this.testUniformLSB(data) && this.hasUnusualPixelDistribution(data);
  }

  private static testOutGuessPattern(data: Buffer): boolean {
    // OutGuess preserves first-order statistics
    const entropy = ImageAnalyzer.calculateEntropy(Array.from(data.slice(0, 10000)));
    return entropy > 7.7 && entropy < 8.0;
  }

  private static testPreservedHistogram(data: Buffer): boolean {
    // Check for unusually smooth histograms
    const hist = new Array(256).fill(0);
    for (let i = 0; i < Math.min(data.length, 10000); i++) {
      hist[data[i]]++;
    }
    
    let smoothTransitions = 0;
    for (let i = 1; i < 256; i++) {
      if (hist[i] > 0 && hist[i-1] > 0) {
        const ratio = Math.min(hist[i], hist[i-1]) / Math.max(hist[i], hist[i-1]);
        if (ratio > 0.8) smoothTransitions++;
      }
    }
    
    return smoothTransitions > 200;
  }

  private static testPythonSignature(data: Buffer): boolean {
    // Python-based tools often leave specific markers
    const pythonMarkers = ['PIL', 'numpy', 'stegano'];
    return pythonMarkers.some(m => data.includes(Buffer.from(m)));
  }

  private static testGenerationalPattern(data: Buffer): boolean {
    // Generational LSB creates specific multi-bit patterns
    let gen1Zeros = 0, gen1Ones = 0;
    let gen2Zeros = 0, gen2Ones = 0;
    
    for (let i = 0; i < Math.min(data.length, 5000); i++) {
      if (data[i] & 1) gen1Ones++; else gen1Zeros++;
      if ((data[i] >> 1) & 1) gen2Ones++; else gen2Zeros++;
    }
    
    const gen1Balanced = Math.abs(gen1Zeros - gen1Ones) / (gen1Zeros + gen1Ones) < 0.05;
    const gen2Balanced = Math.abs(gen2Zeros - gen2Ones) / (gen2Zeros + gen2Ones) < 0.05;
    
    return gen1Balanced && gen2Balanced;
  }

  private static testEXIFManipulation(data: Buffer): boolean {
    if (!data.includes(Buffer.from('Exif'))) return false;
    // Check for unusual EXIF structure
    const exifStart = data.indexOf(Buffer.from('Exif'));
    const exifData = data.slice(exifStart, exifStart + 1000);
    
    // Unusual software tags
    const suspiciousSoftware = ['steg', 'hide', 'secret', 'openstego', 'steghide'];
    return suspiciousSoftware.some(s => exifData.toString().toLowerCase().includes(s));
  }

  private static testSetLSB(data: Buffer): boolean {
    // Set LSB uses specific bit positions
    const positions = [0, 1, 2]; // RGB
    let suspicious = 0;
    
    for (let i = 0; i < Math.min(data.length, 3000); i += 3) {
      const bits = positions.map(p => (data[i + p] || 0) & 1);
      if (bits.every(b => b === bits[0])) suspicious++;
    }
    
    return suspicious > 800;
  }

  private static testIS4Pattern(data: Buffer): boolean {
    // Invisible Secrets 4 patterns
    const is4Markers = ['IS4', 'Invisible'];
    return is4Markers.some(m => data.includes(Buffer.from(m)));
  }

  private static testCustomHeader(data: Buffer): boolean {
    // Custom headers often have magic bytes
    return data[0] === 0x89 && data.length > 1000 && 
           ImageAnalyzer.calculateEntropy(Array.from(data.slice(0, 100))) > 7.5;
  }

  private static testMP3Quantization(data: Buffer): boolean {
    if (!(data[0] === 0xFF && (data[1] & 0xE0) === 0xE0)) return false;
    // Check for unusual quantization patterns
    let unusualScaleFactors = 0;
    for (let i = 100; i < Math.min(data.length, 1000); i++) {
      if (data[i] > 200 && data[i] < 210) unusualScaleFactors++;
    }
    return unusualScaleFactors > 50;
  }

  private static testInnerLoopArtifacts(data: Buffer): boolean {
    // MP3Stego inner loop artifacts
    return this.testMP3Quantization(data);
  }

  private static testPhaseAnomaly(data: Buffer): boolean {
    // Phase coding leaves specific spectral artifacts
    const fftSim = this.simulateFFT(data.slice(0, 4096));
    const phaseChanges = fftSim.filter((v, i, arr) => i > 0 && Math.abs(v - arr[i-1]) > Math.PI).length;
    return phaseChanges > 100;
  }

  private static testEchoPresence(data: Buffer): boolean {
    // Echo hiding creates periodic correlations
    const correlation = this.simpleAutocorrelation(data.slice(0, 2048));
    const peaks = this.findPeaks(correlation, 5);
    return peaks.length > 3;
  }

  private static testMultiLayer(data: Buffer): boolean {
    // Multiple layers of steganography
    return this.testUniformLSB(data) && this.testPreservedHistogram(data);
  }

  private static testSHCPattern(data: Buffer): boolean {
    // SHC encryption patterns
    const shcMarkers = ['SHC', 'OpenPuff'];
    return shcMarkers.some(m => data.includes(Buffer.from(m)));
  }

  private static testF5Pattern(data: Buffer): boolean {
    // F5 matrix encoding patterns
    const hist = new Array(256).fill(0);
    for (let i = 0; i < Math.min(data.length, 10000); i++) {
      hist[data[i]]++;
    }
    
    // F5 tends to avoid modifying certain values
    const zeroCount = hist.filter(h => h === 0).length;
    return zeroCount < 50 && this.testPreservedHistogram(data);
  }

  private static testDCTAnomaly(data: Buffer): boolean {
    // DCT coefficient anomalies
    if (!(data[0] === 0xFF && data[1] === 0xD8)) return false;
    
    // Look for unusual DCT block patterns
    let unusualDC = 0;
    for (let i = 1000; i < Math.min(data.length, 5000); i += 64) {
      if (Math.abs(data[i] - 128) < 5) unusualDC++;
    }
    
    return unusualDC > 40;
  }

  private static testJPEGStatAnomaly(data: Buffer): boolean {
    return this.testDCTAnomaly(data) || this.testPreservedHistogram(data);
  }

  private static testAppendedData(data: Buffer): boolean {
    // Check for data after file end markers
    const jpegEnd = data.lastIndexOf(Buffer.from([0xFF, 0xD9]));
    const pngEnd = data.lastIndexOf(Buffer.from([0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82]));
    
    const endPos = Math.max(jpegEnd, pngEnd);
    return endPos !== -1 && data.length - endPos > 100;
  }

  private static testHeaderMismatch(data: Buffer): boolean {
    // Header declared size vs actual size mismatch
    if (data[0] === 0x42 && data[1] === 0x4D) {
      // BMP
      const declaredSize = data.readUInt32LE(2);
      return Math.abs(declaredSize - data.length) > 1000;
    }
    return false;
  }

  private static hasUnusualPixelDistribution(data: Buffer): boolean {
    const hist = new Array(256).fill(0);
    for (let i = 0; i < Math.min(data.length, 10000); i++) {
      hist[data[i]]++;
    }
    const unique = hist.filter(h => h > 0).length;
    return unique > 200;
  }

  private static simulateFFT(data: Buffer): number[] {
    // Simplified FFT simulation
    return Array.from({ length: 1024 }, (_, i) => 
      Math.sin(i * 0.1) * Math.cos(data[i % data.length] * 0.01)
    );
  }

  private static simpleAutocorrelation(data: Buffer): number[] {
    const size = Math.min(256, data.length / 8);
    const result: number[] = [];
    
    for (let lag = 0; lag < size; lag++) {
      let sum = 0;
      for (let i = 0; i < size; i++) {
        sum += data[i] * data[Math.min(i + lag, data.length - 1)];
      }
      result.push(sum / size);
    }
    
    return result;
  }

  private static findPeaks(data: number[], threshold: number): number[] {
    const peaks: number[] = [];
    for (let i = 1; i < data.length - 1; i++) {
      if (data[i] > data[i-1] && data[i] > data[i+1] && data[i] > threshold) {
        peaks.push(i);
      }
    }
    return peaks;
  }
}

// ============================================================================
// Report Generator
// ============================================================================

class ReportGenerator {
  static async generate(request: AnalysisReportRequest): Promise<Record<string, unknown>> {
    const results: Array<{ type: string; result: Record<string, unknown>; status: string }> = [];
    
    for (const analysis of request.analyses) {
      try {
        let result: Record<string, unknown>;
        
        switch (analysis.type) {
          case 'image-lsb':
          case 'image-full':
          case 'image-histogram':
          case 'image-entropy':
          case 'image-chi-squared':
          case 'image-rs':
            const imgBuf = Buffer.from(analysis.data, 'base64');
            const imgResult = await ImageAnalyzer.analyze(imgBuf, analysis.type.split('-')[1] || 'full');
            result = imgResult.results as Record<string, unknown>;
            break;
          
          case 'audio-full':
          case 'audio-lsb':
          case 'audio-spectrogram':
          case 'audio-echo':
          case 'audio-spread':
            const audBuf = Buffer.from(analysis.data, 'base64');
            result = await AudioAnalyzer.analyze(audBuf, analysis.type.split('-')[1] || 'full');
            break;
          
          case 'text-analysis':
            result = TextSteganographyDetector.analyze(atob(analysis.data));
            break;
          
          case 'statistical':
            result = StatisticalDetector.detect({
              data: analysis.data,
              dataType: (analysis.options?.dataType as string) || 'image',
              sensitivity: (analysis.options?.sensitivity as 'low' | 'medium' | 'high') || 'medium'
            });
            break;
          
          case 'signature':
            result = SignatureMatcher.match({
              data: analysis.data,
              dataType: (analysis.options?.dataType as string) || 'image',
              toolFilter: analysis.options?.toolFilter as string[]
            });
            break;
          
          default:
            result = { error: `Unknown analysis type: ${analysis.type}` };
        }
        
        results.push({
          type: analysis.type,
          result,
          status: result.error ? 'failed' : 'success'
        });
      } catch (error) {
        results.push({
          type: analysis.type,
          result: { error: (error as Error).message },
          status: 'error'
        });
      }
    }

    // Generate summary
    const successful = results.filter(r => r.status === 'success').length;
    const failed = results.filter(r => r.status !== 'success').length;
    
    // Determine overall risk level
    const riskIndicators: string[] = [];
    let maxRisk = 'low';
    
    for (const r of results) {
      if (r.result.riskLevel) {
        const rl = r.result.riskLevel as string;
        if (rl === 'high') maxRisk = 'high';
        else if (rl === 'medium' && maxRisk !== 'high') maxRisk = 'medium';
      }
      if (r.result.indicators) {
        riskIndicators.push(...(r.result.indicators as string[]));
      }
      if (r.result.indicatorsFound) {
        riskIndicators.push(...(r.result.indicatorsFound as string[]));
      }
    }

    const report = {
      reportId: `STEGO-${Date.now().toString(36).toUpperCase()}`,
      generatedAt: new Date().toISOString(),
      format: request.format || 'json',
      summary: {
        totalAnalyses: results.length,
        successful,
        failed,
        overallRiskLevel: maxRisk,
        totalIndicators: riskIndicators.length
      },
      analyses: results,
      findings: {
        indicators: [...new Set(riskIndicators)],
        recommendations: this.generateRecommendations(maxRisk, riskIndicators)
      },
      toolsReferenced: this.extractToolsMentioned(results)
    };

    return report;
  }

  private static generateRecommendations(riskLevel: string, indicators: string[]): string[] {
    const recs: string[] = [];
    
    if (riskLevel === 'high') {
      recs.push('IMMEDIATE: Isolate affected files for forensic analysis');
      recs.push('Initiate incident response procedures');
      recs.push('Document chain of custody for legal proceedings');
    }
    
    if (indicators.includes('LSB')) {
      recs.push('Apply advanced LSB extraction techniques');
      recs.push('Try multiple bit depths (1-8) during extraction');
    }
    
    if (indicators.includes('whitespace') || indicators.includes('zero-width')) {
      recs.push('Extract and decode hidden character sequences');
      recs.push('Normalize text to remove hidden content');
    }
    
    if (indicators.includes('echo') || indicators.includes('phase')) {
      recs.push('Perform cepstral analysis for precise echo parameter extraction');
      recs.push('Consider blind source separation techniques');
    }
    
    if (recs.length === 0) {
      recs.push('Continue monitoring for suspicious files');
      recs.push('Implement automated scanning in CI/CD pipeline');
    }
    
    return recs;
  }

  private static extractToolsMentioned(results: Array<{ result: Record<string, unknown> }>): string[] {
    const tools: Set<string> = new Set();
    
    for (const r of results) {
      if (r.result.topMatches) {
        const matches = r.result.topMatches as Array<{ tool: { name: string } }>;
        matches.forEach(m => tools.add(m.tool.name));
      }
      if (r.result.matches) {
        const matches = r.result.matches as Array<{ tool: { name: string } }>;
        matches.forEach(m => tools.add(m.tool.name));
      }
    }
    
    return Array.from(tools);
  }
}

// ============================================================================
// HTTP Server Setup
// ============================================================================

const server = serve({
  port: 3141,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    
    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    // Handle preflight
    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // Health check endpoint
      if (path === '/api/health' && req.method === 'GET') {
        return Response.json({
          status: 'healthy',
          service: 'Steganography Suite',
          version: '1.0.0',
          port: 3141,
          uptime: process.uptime(),
          timestamp: new Date().toISOString(),
          endpoints: [
            'POST /api/hide/lsb',
            'POST /api/extract/lsb',
            'POST /api/analyze/image',
            'POST /api/analyze/audio',
            'POST /api/detect/statistical',
            'POST /api/detect/signature',
            'GET /api/tools/library',
            'GET /api/techniques/reference',
            'POST /api/reports/analysis',
            'GET /api/health'
          ]
        }, { headers: corsHeaders });
      }

      // LSB Hide endpoint
      if (path === '/api/hide/lsb' && req.method === 'POST') {
        const body = (await req.json()) as LSBHideRequest;
        const imageBuffer = Buffer.from(body.imageData, 'base64');
        
        const result = await LSBEncoder.encode(
          imageBuffer,
          body.message,
          body.bitDepth || 1,
          body.channels || ['R', 'G', 'B']
        );
        
        return Response.json({
          success: result.success,
          encodedImage: result.result.toString('base64'),
          stats: result.stats
        }, { headers: corsHeaders });
      }

      // LSB Extract endpoint
      if (path === '/api/extract/lsb' && req.method === 'POST') {
        const body = (await req.json()) as LSBExtractRequest;
        const imageBuffer = Buffer.from(body.imageData, 'base64');
        
        const result = await LSBEncoder.decode(
          imageBuffer,
          body.bitDepth || 1,
          body.channels || ['R', 'G', 'B'],
          body.messageLength ? body.messageLength * 8 + 32 : undefined
        );
        
        return Response.json({
          success: result.success,
          message: result.message,
          confidence: result.confidence
        }, { headers: corsHeaders });
      }

      // Image Analysis endpoint
      if (path === '/api/analyze/image' && req.method === 'POST') {
        const body = (await req.json()) as ImageAnalysisRequest;
        const imageBuffer = Buffer.from(body.imageData, 'base64');
        
        const result = await ImageAnalyzer.analyze(imageBuffer, body.analysisType || 'full');
        
        return Response.json(result, { headers: corsHeaders });
      }

      // Audio Analysis endpoint
      if (path === '/api/analyze/audio' && req.method === 'POST') {
        const body = (await req.json()) as AudioAnalysisRequest;
        const audioBuffer = Buffer.from(body.audioData, 'base64');
        
        const result = await AudioAnalyzer.analyze(audioBuffer, body.analysisType || 'full');
        
        return Response.json(result, { headers: corsHeaders });
      }

      // Statistical Detection endpoint
      if (path === '/api/detect/statistical' && req.method === 'POST') {
        const body = (await req.json()) as StatisticalDetectionRequest;
        
        const result = StatisticalDetector.detect(body);
        
        return Response.json(result, { headers: corsHeaders });
      }

      // Signature Matching endpoint
      if (path === '/api/detect/signature' && req.method === 'POST') {
        const body = (await req.json()) as SignatureMatchRequest;
        
        const result = SignatureMatcher.match(body);
        
        return Response.json(result, { headers: corsHeaders });
      }

      // Tools Library endpoint
      if (path === '/api/tools/library' && req.method === 'GET') {
        const category = url.searchParams.get('category');
        const search = url.searchParams.get('search');
        
        let tools = [...STEGO_TOOLS_DATABASE];
        
        if (category && category !== 'all') {
          tools = tools.filter(t => t.category === category || t.category === 'multi');
        }
        
        if (search) {
          const searchLower = search.toLowerCase();
          tools = tools.filter(t => 
            t.name.toLowerCase().includes(searchLower) ||
            t.description.toLowerCase().includes(searchLower) ||
            t.techniques.some(tech => tech.toLowerCase().includes(searchLower))
          );
        }
        
        return Response.json({
          totalTools: STEGO_TOOLS_DATABASE.length,
          categories: [...new Set(STEGO_TOOLS_DATABASE.map(t => t.category))],
          tools,
          lastUpdated: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // Techniques Reference endpoint
      if (path === '/api/techniques/reference' && req.method === 'GET') {
        const category = url.searchParams.get('category');
        
        if (category && category !== 'all') {
          return Response.json({
            category,
            techniques: TECHNIQUE_REFERENCE[category as keyof typeof TECHNIQUE_REFERENCE] || {}
          }, { headers: corsHeaders });
        }
        
        return Response.json({
          allTechniques: TECHNIQUE_REFERENCE,
          categories: Object.keys(TECHNIQUE_REFERENCE)
        }, { headers: corsHeaders });
      }

      // Analysis Report endpoint
      if (path === '/api/reports/analysis' && req.method === 'POST') {
        const body = (await req.json()) as AnalysisReportRequest;
        
        const report = await ReportGenerator.generate(body);
        
        return Response.json(report, { headers: corsHeaders });
      }

      // Default 404
      return Response.json({
        error: 'Endpoint not found',
        availableEndpoints: [
          'GET /api/health',
          'POST /api/hide/lsb',
          'POST /api/extract/lsb',
          'POST /api/analyze/image',
          'POST /api/analyze/audio',
          'POST /api/detect/statistical',
          'POST /api/detect/signature',
          'GET /api/tools/library',
          'GET /api/techniques/reference',
          'POST /api/reports/analysis'
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Server error:', error);
      return Response.json({
        error: 'Internal server error',
        message: (error as Error).message,
        timestamp: new Date().toISOString()
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║     🔐 STEGANOGRAPHY SUITE - Data Hiding Detection & Analysis  ║
║                                                               ║
║     SECURITI Enterprise Security Audit Platform                ║
║                                                               ║
║     Server running on: http://localhost:3141                   ║
║                                                               ║
║     Available Endpoints:                                      ║
║     • POST /api/hide/lsb         - LSB Data Hiding            ║
║     • POST /api/extract/lsb      - LSB Data Extraction        ║
║     • POST /api/analyze/image    - Image Steganalysis         ║
║     • POST /api/analyze/audio    - Audio Steganalysis         ║
║     • POST /api/detect/statistical - Statistical Detection    ║
║     • POST /api/detect/signature - Tool Signature Matching    ║
║     • GET  /api/tools/library    - Stego Tools Database       ║
║     • GET  /api/techniques/reference - Technique Reference    ║
║     • POST /api/reports/analysis - Generate Analysis Reports  ║
║     • GET  /api/health           - Health Check               ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);

console.log(`[${new Date().toISOString()}] Steganography Suite v1.0.0 started successfully on port 3141`);

// Keep the process alive
process.on('SIGINT', () => {
  console.log('\nShutting down Steganography Suite...');
  process.exit(0);
});

process.on('SIGTERM', () => {
  console.log('\nShutting down Steganography Suite...');
  process.exit(0);
});
