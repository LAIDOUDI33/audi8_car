# SECURITI Enterprise Security Audit Platform - Dockerfile
# Multi-stage build for optimized production image

# ============ BUILD STAGE ============
FROM node:20-alpine AS builder

WORKDIR /app

# Install dependencies first (better layer caching)
COPY package.json bun.lockb* ./
RUN corepack enable && corepack prepare bun@latest --activate

# Install bun and dependencies
RUN npm install -g bun
RUN bun install --frozen-lockfile || bun install

# Copy source code
COPY . .

# Generate Prisma client and push schema
RUN npx prisma generate
RUN npx prisma db push --accept-data-loss || true

# Build the application
RUN bun run build

# ============ PRODUCTION STAGE ============
FROM node:20-alpine AS runner

WORKDIR /app

# Install bun for runtime
RUN corepack enable && corepack prepare bun@latest --active
RUN npm install -g bun

# Copy built assets from builder
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
COPY --from=builder /app/public ./public
COPY --from=builder /app/prisma ./prisma
COPY --from=builder /app/db ./db
COPY --from=builder /app/node_modules/.prisma ./node_modules/.prisma
COPY --from=builder /app/node_modules/@prisma ./node_modules/@prisma

# Create non-root user for security
RUN addgroup -g 1001 -S securiti && \
    adduser -S securiti -u 1001 -G securiti

# Set proper permissions
chown -R securiti:securiti /app
chmod +x /app/server.js

# Switch to non-root user
USER securiti

# Environment variables
ENV NODE_ENV=production
ENV PORT=3000
ENV HOSTNAME="0.0.0.0"

# Expose port
EXPOSE 3000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:3000/api/health || exit 1

# Start the server
CMD ["node", "server.js"]
