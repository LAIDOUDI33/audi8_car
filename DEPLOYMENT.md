# 🚀 SECURITI Platform - Complete Deployment Guide

## Quick Start (3 Methods)

### Method 1: Local Development (Easiest)
```bash
./deploy.sh local
# Or manually:
bun install && bun run setup && bun run dev
```
**Access:** http://localhost:3000

---

### Method 2: Docker (Recommended for Production)
```bash
./deploy.sh docker
# Or manually:
docker compose up -d --build
```
**Access:** http://localhost:3000

---

### Method 3: Production Build (VPS/Server)
```bash
./deploy.sh production
# Then start:
bun run start
# Or with PM2:
pm2 start .next/standalone/server.js --name securiti
```

---

## Detailed Deployment Instructions

### Prerequisites

| Tool | Version | Required For |
|------|---------|--------------|
| [Bun](https://bun.sh) | 1.0+ | All deployments |
| [Node.js](https://nodejs.org) | 20+ | Production without Bun |
| [Docker](https://docker.com) | 24+ | Docker deployment |
| [PM2](https://pm2.keymetrics.io) | 5+ | Production process manager |

---

## Option A: Deploy to VPS/Dedicated Server

### Step 1: Prepare Server
```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install Node.js 20
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt-get install -y nodejs

# Install Bun
curl -fsSL https://bun.sh/install | bash

# Install PM2 globally
npm install -g pm2

# Install Git
sudo apt install -y git
```

### Step 2: Clone/Copy Project
```bash
# Via Git
git clone <your-repo-url> /opt/securiti
cd /opt/securiti

# Or copy files manually
scp -r ./SECURITI/* user@server:/opt/securiti/
ssh user@server
cd /opt/securiti
```

### Step 3: Setup & Build
```bash
# Install dependencies
bun install

# Setup database
bun run setup

# Build for production
bun run build
```

### Step 4: Configure Environment
```bash
# Create .env.production file
cat > .env.production << 'EOF'
NODE_ENV=production
DATABASE_URL="file:./db/custom.db"
# Add any other env vars here
EOF
```

### Step 5: Start with PM2
```bash
# Start application
pm2 start .next/standalone/server.js \
    --name "securiti" \
    --env production

# Save PM2 config
pm2 save

# Setup startup script
pm2 startup
# Run the command pm2 outputs (usually with sudo)
pm2 save again
```

### Step 6: Setup Reverse Proxy (Nginx)
```bash
# Install Nginx
sudo apt install -y nginx

# Create config
sudo tee /etc/nginx/sites-available/securiti << 'EOF'
server {
    listen 80;
    server_name your-domain.com;  # Change this!

    location / {
        proxy_pass http://localhost:3000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_cache_bypass $http_upgrade;
        
        # Increase timeout for long scans
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
}
EOF

# Enable site
sudo ln -s /etc/nginx/sites-available/securiti /etc/nginx/sites-enabled/
sudo rm /etc/nginx/sites-enabled/default  # Remove default
sudo nginx -t && sudo systemctl restart nginx
```

### Step 7: SSL Certificate (Optional but Recommended)
```bash
# Install Certbot
sudo apt install -y certbot python3-certbot-nginx

# Get SSL certificate
sudo certbot --nginx -d your-domain.com

# Auto-renewal is configured automatically
```

---

## Option B: Deploy to Cloud Platforms

### Railway (Easiest Cloud Deploy)
1. Push code to GitHub
2. Go to [railway.app](https://railway.app)
3. Click "Deploy from GitHub"
4. Select your repo
5. Railway auto-detects Next.js!
6. Set env var: `DATABASE_URL=sqlite:./dev.db`
7. Click **Deploy**

### Vercel (Official Next.js Hosting)
1. Push code to GitHub
2. Go to [vercel.com](https://vercel.com)
3. Import your repo
4. Settings:
   - Framework Preset: Next.js
   - Build Command: `bun run build`
   - Output Directory: `.next`
5. Add environment variables
6. Deploy!

### DigitalOcean App Platform
1. Create account at [digitalocean.com](https://digitalocean.com)
2. Create new App, link GitHub repo
3. Configure:
   - Build Command: `bun run build`
   - Run Command: `bun run start`
   - HTTP Port: 3000
4. Deploy!

---

## Option C: Docker Deployment

### Single Container
```bash
# Build image
docker build -t securiti-platform .

# Run container
docker run -d \
    --name securiti \
    -p 3000:3000 \
    -v securiti-db:/app/db \
    --restart unless-stopped \
    securiti-platform
```

### With Docker Compose (Recommended)
```bash
# Start all services
docker compose up -d --build

# View logs
docker compose logs -f

# Stop services
docker compose down

# Restart
docker compose restart
```

---

## Post-Deployment Checklist

After deploying, verify:

- [ ] Dashboard loads at http://your-server:3000
- [ ] Health check returns OK: `/api/health`
- [ ] Tools list loads: `/api/tools` (should show 30 tools)
- [ ] Can create a scan from the UI
- [ ] Can launch a tool (works in simulation mode)

---

## Troubleshooting

### Port already in use
```bash
# Find what's using port 3000
lsof -i :3000
# Kill the process
kill -9 <PID>
```

### Database errors
```bash
# Regenerate Prisma client
npx prisma generate

# Reset database
bun run db:push --accept-data-loss
```

### Permission denied
```bash
# Fix permissions
chmod +x deploy.sh
chown -R user:user ./db/
```

### PM2 commands
```bash
pm2 list              # List all apps
pm2 logs securiti     # View logs
pm2 restart securiti  # Restart app
pm2 stop securiti     # Stop app
pm2 delete securiti   # Remove app
pm2 monit             # Monitor dashboard
```

---

## Security Recommendations for Production

1. **Change default ports** if exposing publicly
2. **Use HTTPS** (SSL/TLS certificate)
3. **Set up firewall** (ufw/iptables)
4. **Enable authentication** (add login page)
5. **Regular updates**: `bun update` periodically
6. **Backups**: Backup SQLite database regularly
7. **Rate limiting**: Already built-in (30 req/min per IP)

---

## Support

For issues:
1. Check logs: `pm2 logs securiti` or `docker compose logs`
2. Verify health: `curl http://localhost:3000/api/health`
3. Check database: Ensure `db/custom.db` exists and is writable
