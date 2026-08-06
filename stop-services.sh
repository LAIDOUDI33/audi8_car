#!/bin/bash
# Enterprise Security Audit Platform - Stop Script
# Stops all microservices and the Next.js frontend

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║   🛑 Enterprise Security Audit Platform - Stopping...       ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""

PID_DIR="./pids"

# Stop all services
if [ -d "$PID_DIR" ]; then
    for pid_file in $PID_DIR/*.pid; do
        if [ -f "$pid_file" ]; then
            service_name=$(basename "$pid_file" .pid)
            pid=$(cat "$pid_file")
            
            if kill -0 "$pid" 2>/dev/null; then
                echo "🛑 Stopping $service_name (PID: $pid)..."
                kill "$pid" 2>/dev/null || true
                rm -f "$pid_file"
            else
                echo "⚠️  $service_name already stopped"
                rm -f "$pid_file"
            fi
        fi
    done
fi

# Kill any remaining bun processes on service ports
echo ""
echo "🧹 Cleaning up remaining processes..."
pkill -f "mini-services" 2>/dev/null || true

# Clean up PID directory
rm -rf "$PID_DIR" 2>/dev/null || true

echo ""
echo "✅ All services stopped!"
