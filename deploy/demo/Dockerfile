# The public demo host: guestpass beside the Node runtime its sample
# project's command needs.
ARG GUESTPASS_IMAGE=guestpass-gateway:local
FROM ${GUESTPASS_IMAGE} AS guestpass

FROM node:22-bookworm-slim
COPY --from=guestpass /usr/local/bin/guestpass /usr/local/bin/guestpass
USER 65532:65532
ENTRYPOINT ["guestpass", "expose"]
