FROM alpine:3.20

RUN apk add --no-cache openvpn iptables iptables-legacy iproute2 ca-certificates

COPY gatepool-worker /usr/local/bin/gatepool-worker

ENTRYPOINT ["/usr/local/bin/gatepool-worker"]
