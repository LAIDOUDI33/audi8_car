import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";
import { Toaster } from "@/components/ui/toaster";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "Enterprise Security Audit Platform",
  description: "100% Self-Contained Enterprise Security Audit & Penetration Testing Platform. Native port scanning, web vulnerability detection, and attack path mapping without external tools.",
  keywords: ["Security", "Penetration Testing", "Vulnerability Scanner", "Port Scanner", "SQL Injection", "XSS", "SSRF", "Next.js", "TypeScript"],
  authors: [{ name: "Security Audit Team" }],
  icons: {
    icon: "/favicon.ico",
  },
  openGraph: {
    title: "Enterprise Security Audit Platform",
    description: "100% Self-Contained Native Scanning - No External Tools Required",
    type: "website",
  },
  twitter: {
    card: "summary_large_image",
    title: "Enterprise Security Audit Platform",
    description: "Native Port Scanning, Web Vulnerability Detection, Attack Path Mapping",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body
        className={`${geistSans.variable} ${geistMono.variable} antialiased bg-background text-foreground`}
      >
        {children}
        <Toaster />
      </body>
    </html>
  );
}
