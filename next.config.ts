import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "standalone",
  
  // FIX: Enable TypeScript type checking in production builds
  typescript: {
    ignoreBuildErrors: false,
  },
  
  // FIX: Enable React strict mode for development warnings
  reactStrictMode: true,
  
  // Allow cross-origin access from network IPs during development
  allowedDevOrigins: [
    '10.15.1.38',
    'localhost',
    '127.0.0.1',
    '::1',
  ],

  // FIX: Security headers for all API routes
  async headers() {
    return [
      {
        source: '/api/:path*',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'X-XSS-Protection', value: '1; mode=block' },
          { 
            key: 'Content-Security-Policy', 
            value: "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'" 
          },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
        ],
      },
      {
        source: '/:path*',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'X-XSS-Protection', value: '1; mode=block' },
        ],
      },
    ];
  },
};

export default nextConfig;
