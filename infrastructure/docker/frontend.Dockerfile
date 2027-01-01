# syntax=docker/dockerfile:1.7
# PhishGuard AI - Next.js frontend image (optional container deployment; Vercel is
# the reference frontend host, see infrastructure/cloud/README.md).
#
# Build context: frontend/.
#   docker build -f infrastructure/docker/frontend.Dockerfile -t phishguard/frontend:local frontend
#
# Notes:
#   - Requires `output: "standalone"` in next.config.ts (present) so the runtime
#     image contains only the traced server bundle.
#   - NEXT_PUBLIC_* values are compiled into the browser bundle at BUILD time;
#     they are public configuration, never secrets. Rebuild the image to change
#     them.
#   - Only explicitly listed source paths are copied (the host's node_modules
#     and .next are never sent to the daemon because the build context is
#     frontend/ and COPY entries are explicit). If new top-level source
#     directories are added to the frontend, add them here.
#   - Runs as non-root UID/GID 10001 on port 3000. Intended for a read-only
#     root filesystem with a writable tmpfs at /tmp and /app/.next/cache.

ARG NODE_IMAGE=node:22-alpine

# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS deps

WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS builder

WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1

# Public build-time configuration (non-secret). Override with --build-arg.
ARG NEXT_PUBLIC_API_BASE_URL=http://localhost:8000/api/v1
ARG NEXT_PUBLIC_APP_ENV=production
ARG NEXT_PUBLIC_FEATURE_THREAT_GRAPH=false
ARG NEXT_PUBLIC_FEATURE_AWARENESS=true
ENV NEXT_PUBLIC_API_BASE_URL=${NEXT_PUBLIC_API_BASE_URL} \
    NEXT_PUBLIC_APP_ENV=${NEXT_PUBLIC_APP_ENV} \
    NEXT_PUBLIC_FEATURE_THREAT_GRAPH=${NEXT_PUBLIC_FEATURE_THREAT_GRAPH} \
    NEXT_PUBLIC_FEATURE_AWARENESS=${NEXT_PUBLIC_FEATURE_AWARENESS}

COPY --from=deps /app/node_modules ./node_modules
COPY package.json package-lock.json next.config.ts tsconfig.json postcss.config.mjs ./
COPY app ./app
COPY components ./components
COPY lib ./lib

RUN mkdir -p public && npm run build

# ---------------------------------------------------------------------------
# Runtime (Next.js standalone server)
# ---------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS runner

WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0 \
    HOME=/tmp

RUN addgroup --system --gid 10001 nodejs \
    && adduser --system --uid 10001 --ingroup nodejs nextjs \
    && mkdir -p /app/.next/cache \
    && chown -R nextjs:nodejs /app

COPY --from=builder --chown=nextjs:nodejs /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

USER 10001:10001
EXPOSE 3000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
    CMD ["node", "-e", "fetch('http://127.0.0.1:3000/').then(function(r){process.exit(r.status<500?0:1)}).catch(function(){process.exit(1)})"]

CMD ["node", "server.js"]
