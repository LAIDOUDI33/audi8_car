#!/bin/bash
##############################################################################
# Enterprise Security Audit Platform - Production Startup Script v2.0
# Robust production startup with health checks, logging, and monitoring
##############################################################################

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICES_DIR="$SCRIPT_DIR/mini-services"
LOG_DIR="$SCRIPT_DIR/logs"
PID_DIR="$SCRIPT_DIR/pids"
DATA_DIR="$SCRIPT_DIR/db"

# Platform info
PLATFORM_NAME="SECURITI"
PLATFORM_VERSION="1.0.0"
TOTAL_SERVICES=30

# Create necessary directories
mkdir -p "$LOG_DIR" "$PID_DIR" "$DATA_DIR"

# ==================== UTILITY FUNCTIONS ====================

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[✓]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[!]${NC} $1"
}

log_error() {
    echo -e "${RED}[✗]${NC} $1"
}

print_header() {
    echo ""
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║  $1"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo ""
}

# Check if a port is in use
port_in_use() {
    netstat -tuln 2>/dev/null | grep -q ":$1 " || ss -tuln 2>/dev/null | grep -q ":$1 "
}

# Check if process is running
is_running() {
    local pid=$1
    kill -0 "$pid" 2>/dev/null
}

# Wait for service to be healthy
wait_for_service() {
    local port=$1
    local name=$2
    local max_attempts=10
    local attempt=1
    
    while [ $attempt -le $max_attempts ]; do
        if curl -s "http://localhost:$port/health" > /dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
        ((attempt++))
    done
    return 1
}

# ==================== SERVICE MANAGEMENT ====================

start_service() {
    local service_name=$1
    local service_dir="$SERVICES_DIR/$service_name"
    local log_file="$LOG_DIR/${service_name}.log"
    local pid_file="$PID_DIR/${service_name}.pid"
    
    # Check if service directory exists
    if [ ! -d "$service_dir" ]; then
        log_warning "Service directory not found: $service_name"
        return 1
    fi
    
    # Check if service entry point exists
    if [ ! -f "$service_dir/index.ts" ] && [ ! -f "$service_dir/index.js" ]; then
        log_warning "Service entry point not found: $service_name"
        return 1
    fi
    
    # Check if already running
    if [ -f "$pid_file" ]; then
        local existing_pid=$(cat "$pid_file")
        if is_running "$existing_pid"; then
            log_warning "$service_name is already running (PID: $existing_pid)"
            return 0
        fi
    fi
    
    # Start the service
    cd "$service_dir"
    bun run index.ts > "$log_file" 2>&1 &
    local pid=$!
    cd - > /dev/null
    
    # Save PID
    echo $pid > "$pid_file"
    
    # Small delay to let service start
    sleep 0.15
    
    # Verify it's running
    if is_running "$pid"; then
        return 0
    else
        log_error "Failed to start $service_name"
        rm -f "$pid_file"
        return 1
    fi
}

stop_service() {
    local service_name=$1
    local pid_file="$PID_DIR/${service_name}.pid"
    
    if [ ! -f "$pid_file" ]; then
        return 0
    fi
    
    local pid=$(cat "$pid_file")
    
    if is_running "$pid"; then
        kill "$pid" 2>/dev/null || true
        sleep 0.5
        
        # Force kill if still running
        if is_running "$pid"; then
            kill -9 "$pid" 2>/dev/null || true
        fi
    fi
    
    rm -f "$pid_file"
}

# ==================== MAIN SEQUENCES ====================

start_all_services() {
    print_header "🚀 Starting ${PLATFORM_NAME} Platform v${PLATFORM_VERSION}"
    
    local started=0
    local failed=0
    
    # Core Services (Ports 3008-3013)
    log_info "Starting Core Services..."
    for svc in port-scanner service-fingerprinter web-scanner exploit-verifier attack-mapper tls-analyzer; do
        if start_service "$svc"; then
            log_success "Started: $svc"
            ((started++))
        else
            log_error "Failed: $svc"
            ((failed++))
        fi
    done
    
    # Reconnaissance Suite (Ports 3020-3023, 3062)
    log_info ""
    log_info "Starting Reconnaissance Services..."
    for svc in dns-enumerator subdomain-scanner tech-detector waf-detector host-discovery; do
        if start_service "$svc"; then
            log_success "Started: $svc"
            ((started++))
        else
            log_error "Failed: $svc"
            ((failed++))
        fi
    done
    
    # Discovery Tools (Ports 3030-3031)
    log_info ""
    log_info "Starting Discovery Services..."
    for svc in directory-buster fuzzer; do
        if start_service "$svc"; then
            log_success "Started: $svc"
            ((started++))
        else
            log_error "Failed: $svc"
            ((failed++))
        fi
    done
    
    # Vulnerability Scanners (Ports 3040-3049)
    log_info ""
    log_info "Starting Vulnerability Scanners..."
    for svc in sqli-scanner xss-scanner ssrf-scanner cmdi-scanner xxe-scanner path-traversal-scanner csrf-scanner headers-scanner auth-scanner disclosure-scanner; do
        if start_service "$svc"; then
            log_success "Started: $svc"
            ((started++))
        else
            log_error "Failed: $svc"
            ((failed++))
        fi
    done
    
    # Attack & Exploitation Tools (Ports 3050-3054)
    log_info ""
    log_info "Starting Attack & Exploitation Tools..."
    for svc in brute-forcer hash-cracker post-exploit api-scanner container-scanner; do
        if start_service "$svc"; then
            log_success "Started: $svc"
            ((started++))
        else
            log_error "Failed: $svc"
            ((failed++))
        fi
    done
    
    # Advanced Modules (Ports 3060-3061)
    log_info ""
    log_info "Starting Advanced Modules..."
    for svc in cloud-scanner compliance-checker; do
        if start_service "$svc"; then
            log_success "Started: $svc"
            ((started++))
        else
            log_error "Failed: $svc"
            ((failed++))
        fi
    done
    
    echo ""
    echo "──────────────────────────────────────────────────────"
    echo -e "  Services: ${GREEN}$started started${NC} | ${RED}$failed failed${NC}"
    echo ""
    
    return $failed
}

start_frontend() {
    log_info "Starting Next.js Frontend on port 3000..."
    
    # Check if already running
    if [ -f "$PID_DIR/nextjs.pid" ]; then
        local existing_pid=$(cat "$PID_DIR/nextjs.pid")
        if is_running "$existing_pid"; then
            log_warning "Frontend is already running (PID: $existing_pid)"
            return 0
        fi
    fi
    
    cd "$SCRIPT_DIR"
    bun run dev > "$LOG_DIR/nextjs.log" 2>&1 &
    local pid=$!
    echo $pid > "$PID_DIR/nextjs.pid"
    
    sleep 3
    
    if is_running "$pid"; then
        log_success "Frontend started (PID: $pid)"
        return 0
    else
        log_error "Failed to start frontend"
        return 1
    fi
}

health_check() {
    print_header "📊 Service Health Check"
    
    local healthy=0
    local unhealthy=0
    
    echo "Checking microservices..."
    echo ""
    
    for pid_file in "$PID_DIR"/*.pid; do
        [ -f "$pid_file" ] || continue
        
        local service_name=$(basename "$pid_file" .pid)
        local pid=$(cat "$pid_file")
        
        if is_running "$pid"; then
            echo -e "  ${GREEN}●${NC} $service_name (PID: $pid)"
            ((healthy++))
        else
            echo -e "  ${RED}○${NC} $service_name (not running)"
            ((unhealthy++))
        fi
    done
    
    echo ""
    echo "──────────────────────────────────────────────────────"
    echo -e "  Total: $((healthy + unhealthy)) | ${GREEN}Healthy: $healthy${NC} | ${RED}Unhealthy: $unhealthy${NC}"
    
    # Check frontend
    if curl -s http://localhost:3000 > /dev/null 2>&1; then
        echo -e "  ${GREEN}● Frontend: Running on port 3000${NC}"
    else
        echo -e "  ${RED}○ Frontend: Not responding${NC}"
    fi
}

stop_all() {
    print_header "🛑 Stopping All Services"
    
    # Stop all microservices
    for pid_file in "$PID_DIR"/*.pid; do
        [ -f "$pid_file" ] || continue
        
        local service_name=$(basename "$pid_file" .pid)
        stop_service "$service_name"
        log_success "Stopped: $service_name"
    done
    
    # Kill any remaining bun processes from mini-services
    pkill -f "mini-services.*index.ts" 2>/dev/null || true
    
    log_success "All services stopped"
}

# ==================== MAIN ENTRY POINT ====================

case "${1:-start}" in
    start)
        start_all_services
        echo ""
        start_frontend
        sleep 2
        echo ""
        print_header "✅ ${PLATFORM_NAME} Platform is Ready!"
        echo ""
        echo "  Dashboard:  http://localhost:3000"
        echo "  Logs:      $LOG_DIR/"
        echo "  PIDs:      $PID_DIR/"
        echo ""
        echo "  Commands:"
        echo "    ./start-services.sh status   - Show service status"
        echo "    ./start-services.sh stop     - Stop all services"
        echo "    ./start-services.sh restart  - Restart all services"
        echo ""
        ;;
    stop)
        stop_all
        ;;
    restart)
        stop_all
        sleep 2
        exec "$0" start
        ;;
    status)
        health_check
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}"
        exit 1
        ;;
esac
