# Build from repository root:
#   docker build -f edge/Dockerfile -t bootstrap-oracle .
# Run (offline by default; supply GEMINI_API_KEY only at runtime for live mode):
#   docker run --rm -p 8080:8080 bootstrap-oracle

FROM node:20-slim AS deps
WORKDIR /app
COPY edge/package.json ./
RUN npm install --omit=dev --no-audit --no-fund

FROM node:20-slim
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8080 \
    CSP_PROFILE=edge-proxy
WORKDIR /app
COPY --from=deps --chown=node:node /app/node_modules ./node_modules
COPY --chown=node:node edge/package.json edge/server.mjs edge/codesign.mjs edge/prefix_v1.json ./
COPY --chown=node:node dist/bootstrap-live.html ./dist/bootstrap-live.html
USER node
EXPOSE 8080
CMD ["node", "server.mjs"]
