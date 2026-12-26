# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e
FROM node:22.24.0-bookworm@sha256:9e8b1147e80ab337b0f2f41bfac690fea276ca07260da6131096cee403152d63 AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/console-api/package.json apps/console-api/package.json
COPY apps/console-web/package.json apps/console-web/package.json
COPY apps/portal-web/package.json apps/portal-web/package.json
COPY packages/contracts/package.json packages/contracts/package.json
RUN --mount=type=secret,id=proxy_ca \
    set -eu; \
    if [ -f /run/secrets/proxy_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/proxy_ca; fi; \
    npm ci --workspace @kongpilot/web --include-workspace-root --strict-ssl=true
COPY apps/console-web apps/console-web
# Portal administration shares the safe document readers with the independent
# Portal. Include those imported sources in the isolated Console build.
COPY apps/portal-web/src/components/DocumentReaders.tsx apps/portal-web/src/components/document-safety.ts apps/portal-web/src/components/
# The in-product manual page bundles these reviewed Markdown sources (?raw).
COPY docs/manuals/console-user-guide.md docs/manuals/production-operations-guide.md docs/manuals/
COPY packages packages
RUN npm run build -w @kongpilot/web

FROM nginx:stable-alpine-slim@sha256:2192246648c6f5e77d39051cc572201eca0eb006a4bad0347eeab4768415b682 AS runtime
LABEL org.opencontainers.image.title="KongPilot" org.opencontainers.image.description="Kong 网关管理平台"
# Runtime base digest stays frozen in deploy/images/toolchain.json. Prefer updating
# that reviewed digest over mutable APK repositories. The temporary exact-version
# overlays below are the only approved exceptions; remove them when the digest catches up.
# TEMPORARY overlays (reviewed 2026-12-26): pin Alpine v3.24 busybox/busybox-binsh/ssl_client
# to 1.37.0-r35 (CVE-2025-60876, CVE-2026-38753..38755, CVE-2026-124747, CVE-2026-140044)
# and zlib to 1.4-r0 (CVE-2026-4738). Remove this RUN and the matching
# deploy/images/toolchain.json runtimePackageOverlays entries as soon as a newer
# reviewed nginx:stable-alpine-slim digest ships those versions.
RUN set -eu; \
    apk add --no-cache 'busybox=1.37.0-r35' 'busybox-binsh=1.37.0-r35' 'ssl_client=1.37.0-r35' 'zlib=1.4-r0'; \
    test "$(apk info -e -v busybox)" = 'busybox-1.37.0-r35'; \
    test "$(apk info -e -v busybox-binsh)" = 'busybox-binsh-1.37.0-r35'; \
    test "$(apk info -e -v ssl_client)" = 'ssl_client-1.37.0-r35'; \
    test "$(apk info -e -v zlib)" = 'zlib-1.4-r0'
COPY --chmod=0644 deploy/nginx/console-nginx.conf /etc/nginx/nginx.conf
COPY --chmod=0644 deploy/nginx/default.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/apps/console-web/dist /usr/share/nginx/html
USER 101:101
EXPOSE 8080
ENTRYPOINT ["nginx"]
CMD ["-g", "daemon off;"]
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -Y off -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
