FROM node:24-bookworm-slim
WORKDIR /app
COPY services/auth/package.json services/auth/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
COPY services/auth/server.mjs services/auth/storage.mjs services/auth/init.mjs ./
RUN mkdir /data && chown 65532:65532 /data
USER 65532:65532
EXPOSE 4444 4445
CMD ["node", "server.mjs"]
