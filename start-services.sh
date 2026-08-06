#!/bin/bash
# Enterprise Security Audit Platform - Production Startup Script
# Starts all 28+ microservices and the Next.js frontend

set -e

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║   🚀 Enterprise Security Audit Platform - Starting...       ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""

# Configuration
SERVICES_DIR="./mini-services"
LOG_DIR="./logs"
PID_DIR="./pids"

# Create necessary directories
mkdir -p "$LOG_DIR" "$PID_DIR"

# Function to start a service
start_service() {
    local service_name=$1
    local service_dir="$SERVICES_DIR/$service_name"
    
    if [ -d "$service_dir" ] && [ -f "$service_dir/index.ts" ]; then
        echo "▶️  Starting $service_name..."
        cd "$service_dir"
        bun run index.ts > "../../$LOG_DIR/${service_name}.log" 2>&1 &
        echo $! > "../../$PID_DIR/${service_name}.pid"
        cd ../..
        sleep 0.2
    else
        echo "⚠️  Service $service_name not found, skipping..."
    fi
}

# Core Services (Ports 3008-3013)
echo "📦 Starting Core Services..."
start_service "port-scanner"           # 3008
start_service "service-fingerprinter"  # 3009
start_service "web-scanner"            # 3010
start_service "exploit-verifier"       # 3011
start_service "attack-mapper"          # 3012
start_service "tls-analyzer"           # 3013

# Reconnaissance Suite (Ports 3020-3023, 3062)
echo ""
echo "🔍 Starting Reconnaissance Services..."
start_service "dns-enumerator"         # 3020
start_service "subdomain-scanner"      # 3021
start_service "tech-detector"          # 3022
start_service "waf-detector"           # 3023
start_service "host-discovery"         # 3062

# Discovery Tools (Ports 3030-3031)
echo ""
echo "📂 Starting Discovery Services..."
start_service "directory-buster"       # 3030
start_service "fuzzer"                 # 3031

# Vulnerability Scanners (Ports 3040-3049)
echo ""
echo "🔴 Starting Vulnerability Scanners..."
start_service "sqli-scanner"           # 3040
start_service "xss-scanner"            # 3041
start_service "ssrf-scanner"           # 3042
start_service "cmdi-scanner"           # 3043
start_service "xxe-scanner"            # 3044
start_service "path-traversal-scanner" # 3045
start_service "csrf-scanner"           # 3046
start_service "headers-scanner"        # 3047
start_service "auth-scanner"           # 3048
start_service "disclosure-scanner"     # 3049

# Attack & Exploitation Tools (Ports 3050-3054)
echo ""
echo "⚔️ Starting Attack & Exploitation Tools..."
start_service "brute-forcer"           # 3050
start_service "hash-cracker"           # 3051
start_service "post-exploit"           # 3052
start_service "api-scanner"            # 3053
start_service "container-scanner"      # 3054

# Advanced Modules (Ports 3060-3061)
echo ""
echo "🎯 Starting Advanced Modules..."
start_service "cloud-scanner"          # 3060
start_service "compliance-checker"     # 3061

echo ""
echo "✅ All services started!"
echo ""

# Wait for services to initialize
echo "⏳ Waiting for services to initialize..."
sleep 3

# Check service health
echo ""
echo "📊 Service Health Check:"
echo "──────────────────────────────────────────────────────"

HEALTHY=0
UNHEALTHY=0

for pid_file in $PID_DIR/*.pid; do
    if [ -f "$pid_file" ]; then
        service_name=$(basename "$pid_file" .pid)
        pid=$(cat "$pid_file")
        
        if kill -0 "$pid" 2>/dev/null; then
            echo "  ✅ $service_name (PID: $pid)"
            ((HEALTHY++))
        else
            echo "  ❌ $service_name (not running)"
            ((UNHEALTHY++))
        fi
    fi
done

echo "──────────────────────────────────────────────────────"
echo "  Total: $((HEALTHY + UNHEALTHY)) services | ✅ Healthy: $HEALTHY | ❌ Unhealthy: $UNHEALTHY"
echo ""

# Start Next.js Frontend
echo "🌐 Starting Next.js Frontend on port 3000..."
bun run dev &
NEXTJS_PID=$!
echo $NEXTJS_PID > "$PID_DIR/nextjs.pid"
echo "  ✅ Next.js started (PID: $NEXTJS_PID)"

echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║   ✅ Platform is ready!                                    ║"
echo "╠══════════════════════════════════════════════════════════════╣"
echo "║   Dashboard: http://localhost:3000                         ║"
echo "║   Logs: ./logs/                                            ║"
echo "║   PIDs: ./pids/                                             ║"
echo "╠══════════════════════════════════════════════════════════════╣"
echo "║   To stop all services: ./stop-services.sh                 ║"
echo "╚══════════════════════════════════════════════════════════════╝"
