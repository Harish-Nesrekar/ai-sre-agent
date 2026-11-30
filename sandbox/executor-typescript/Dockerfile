FROM node:22.23.1-bookworm-slim

ENV NODE_ENV=test
RUN npm install --global --no-audit --no-fund typescript@5.8.3 @types/node@22.15.30 \
    && useradd --uid 10001 --create-home sandbox \
    && mkdir -p /workspace/apps /workspace/tests /var/log/sre \
    && chown -R sandbox:sandbox /workspace /var/log/sre

USER 10001:10001
WORKDIR /workspace
CMD ["sleep", "2147483"]
