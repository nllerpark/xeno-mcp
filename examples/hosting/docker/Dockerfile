FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json tsconfig.worker.json ./
RUN npm ci
COPY src ./src
COPY public/xeno.svg ./public/xeno.svg
COPY scripts/embed-brand-assets.mjs ./scripts/embed-brand-assets.mjs
RUN npm run build && npm prune --omit=dev

FROM node:22-bookworm-slim
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./package.json
RUN mkdir /data && chown node:node /data
USER node
ENV XENO_HOST=0.0.0.0 XENO_PORT=8787 XENO_DB_PATH=/data/xeno.sqlite
EXPOSE 8787
CMD ["node", "dist/hosts/node/cli.js"]
