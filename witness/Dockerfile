# SPDX-License-Identifier: Apache-2.0
FROM --platform=$BUILDPLATFORM alpine:3.21 AS prep
RUN mkdir -p /var/lib/nexus-witness && chown 65532:65532 /var/lib/nexus-witness

FROM gcr.io/distroless/static-debian12:nonroot
ARG TARGETARCH
COPY --from=prep --chown=65532:65532 /var/lib/nexus-witness /var/lib/nexus-witness
COPY linux-${TARGETARCH}/nexus-witness /usr/local/bin/nexus-witness
EXPOSE 8379
VOLUME ["/var/lib/nexus-witness"]
ENTRYPOINT ["/usr/local/bin/nexus-witness"]
