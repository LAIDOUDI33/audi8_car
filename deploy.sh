#!/bin/bash

# ============================================================
# SECURITI Platform - Deployment Script
# Usage: ./deploy.sh [option]
# Options: local | docker | production | help
# ============================================================

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}╔══════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║     SECURITI Platform - Deployment Assistant           ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════════════════════════╝${NC}"
echo ""

# Function to print status
print_status() {
    echo -e "${GREEN}✅ $1${NC}"
}

print_warning() {
    echo -e "${YELLOW}⚠️  $1${NC}"
}

print_error() {
    echo -e "${RED}❌ $1${NC}"
}

# Check if bun is installed
check_bun() {
    if ! command -v bun &> /dev/null; then
        print_error "Bun is not installed!"
        echo "   Install Bun: curl -fsSL https://bun.sh/install | bash"
        exit 1
    fi
    print_status "Bun is installed: $(bun --version)"
}

# Local Development Deployment
deploy_local() {
    echo ""
    echo -e "${BLUE}📦 Starting LOCAL development deployment...${NC}"
    echo ""
    
    check_bun
    
    # Install dependencies
    echo "Installing dependencies..."
    bun install
    print_status "Dependencies installed"
    
    # Setup database
    echo "Setting up database..."
    bun run setup 2>/dev/null || true
    print_status "Database ready"
    
    # Start dev server
    echo ""
    echo -e "${GREEN}═══════════════════════════════════════════════════════${NC}"
    echo -e "${GREEN}🚀 Starting SECURITI in DEVELOPMENT mode...${NC}"
    echo -e "${GREEN}═══════════════════════════════════════════════════════${NC}"
    echo ""
    echo "   📍 URL: http://localhost:3000"
    echo "   📊 Dashboard: http://localhost:3000/api/health"
    echo "   ⏹️  Stop with: Ctrl+C"
    echo ""
    
    bun run dev
}

# Docker Deployment
deploy_docker() {
    echo ""
    echo -e "${BLUE}🐳 Starting DOCKER deployment...${NC}"
    echo ""
    
    # Check if Docker is installed
    if ! command -v docker &> /dev/null; then
        print_error "Docker is not installed!"
        echo "   Install Docker: https://docs.docker.com/get-docker/"
        exit 1
    fi
    
    if ! command -v docker-compose &> /dev/null && ! docker compose version &> /dev/null; then
        print_error "Docker Compose is not installed!"
        exit 1
    fi
    
    print_status "Docker is installed: $(docker --version)"
    
    # Build and run with Docker Compose
    echo "Building Docker image..."
    docker compose build --no-cache
    print_status "Docker image built"
    
    echo ""
    echo -e "${GREEN}═══════════════════════════════════════════════════════${NC}"
    echo -e "${GREEN}🚀 Starting SECURITI with DOCKER...${NC}"
    echo -e "${GREEN}═══════════════════════════════════════════════════════${NC}"
    echo ""
    echo "   📍 URL: http://localhost:3000"
    echo "   📊 Health: http://localhost:3000/api/health"
    echo "   📈 Logs: docker compose logs -f"
    echo "   ⏹️  Stop: docker compose down"
    echo ""
    
    docker compose up -d
    
    echo ""
    print_status "SECURITI is running in Docker!"
    echo ""
    echo "View logs with: docker compose logs -f securiti"
}

# Production Build (for VPS/manual deploy)
deploy_production() {
    echo ""
    echo -e "${BLUE}🏭 Starting PRODUCTION build...${NC}"
    echo ""
    
    check_bun
    
    # Clean previous builds
    echo "Cleaning previous builds..."
    rm -rf .next 2>/dev/null || true
    print_status "Cleaned"
    
    # Install dependencies
    echo "Installing production dependencies..."
    bun install --production=false
    print_status "Dependencies installed"
    
    # Setup database
    echo "Setting up database..."
    bun run db:push
    print_status "Database ready"
    
    # Generate Prisma client
    echo "Generating Prisma client..."
    npx prisma generate
    print_status "Prisma client generated"
    
    # Build
    echo "Building for production..."
    bun run build
    print_status "Build completed successfully!"
    
    echo ""
    echo -e "${GREEN}═══════════════════════════════════════════════════════${NC}"
    echo -e "${GREEN}✨ Production build complete!${NC}"
    echo -e "${GREEN}═══════════════════════════════════════════════════════${NC}"
    echo ""
    echo "   To start the production server:"
    echo "     bun run start"
    echo ""
    echo "   Or with PM2:"
    echo "     pm2 start .next/standalone/server.js --name securiti"
    echo ""
}

# Show help
show_help() {
    echo ""
    echo -e "${BLUE}Usage: ./deploy.sh [command]${NC}"
    echo ""
    echo "Commands:"
    echo "  ${GREEN}local${NC}       Start local development server (hot reload)"
    echo "  ${GREEN}docker${NC}      Deploy using Docker/Docker Compose"
    echo "  ${GREEN}production${NC}  Create production build"
    echo "  ${GREEN}help${NC}        Show this help message"
    echo ""
    echo "Examples:"
    echo "  ./deploy.sh local         # Start dev server on :3000"
    echo "  ./deploy.sh docker        # Run in Docker container"
    echo "  ./deploy.sh production    # Build for production"
    echo ""
}

# Main script logic
case "$1" in
    local)
        deploy_local
        ;;
    docker)
        deploy_docker
        ;;
    production|prod|build)
        deploy_production
        ;;
    help|--help|-h)
        show_help
        ;;
    "")
        echo "No command specified."
        show_help
        exit 1
        ;;
    *)
        print_error "Unknown command: $1"
        show_help
        exit 1
        ;;
esac
