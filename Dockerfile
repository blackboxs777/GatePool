FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/gatepool-controller ./cmd/controller \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/gatepool-worker ./cmd/worker

FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app

COPY --from=builder /out/gatepool-controller /usr/local/bin/gatepool-controller
COPY --from=builder /out/gatepool-worker /app/worker-ctx/gatepool-worker
COPY worker/Dockerfile /app/worker-ctx/Dockerfile

VOLUME ["/app/data"]

ENTRYPOINT ["/usr/local/bin/gatepool-controller"]
