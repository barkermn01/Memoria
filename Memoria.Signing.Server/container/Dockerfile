# Memoria signing container: internal-only OpenSSL signing service.
# The Issuing CA private key is NOT part of this image. It is passed at start time by the
# SigningContainer Durable Object (see signing-worker/src/container.ts) and written to a tmpfs file.
FROM node:22-alpine

# OpenSSL is the signing tool of record (handoff section 4 step 5 / section 8).
RUN apk add --no-cache openssl && openssl version

WORKDIR /app
COPY server.mjs ./

ENV PORT=8080
EXPOSE 8080
USER node
CMD ["node", "server.mjs"]
