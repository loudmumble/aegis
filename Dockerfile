# Aegis container image: a static binary on a distroless base.
#
#   docker build -t aegis .
#   docker run --rm -v /opt/zeek/logs/current:/logs:ro -v aegis-data:/data aegis
#
# The default command follows Zeek logs mounted at /logs and keeps its
# SQLite history and alert log in /data.
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY main.go ./
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid= -X github.com/loudmumble/aegis/internal/version.Version=${VERSION#v}" -o /out/aegis . && /out/aegis version

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/aegis /usr/local/bin/aegis
COPY deploy/config/aegis.yaml /etc/aegis/aegis.yaml
WORKDIR /data
USER nonroot:nonroot
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/aegis"]
CMD ["watch", "--config", "/etc/aegis/aegis.yaml", "/logs"]
