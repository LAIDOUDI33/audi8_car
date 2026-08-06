import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "standalone",
  /* config options here */
  typescript: {
    ignoreBuildErrors: true,
  },
  reactStrictMode: false,
  // Allow cross-origin access from network IPs during development
  allowedDevOrigins: [
    '10.15.1.38',
    'localhost',
    '127.0.0.1',
    '::1',
  ],
};

export default nextConfig;
