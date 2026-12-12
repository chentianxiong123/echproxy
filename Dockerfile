FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags "-X main.version=docker" -o /out/echproxy ./cmd/echproxy \
    && CGO_ENABLED=0 go build -ldflags "-X main.version=docker" -o /out/sniff ./cmd/sniff

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=build /out/echproxy /app/echproxy
COPY --from=build /out/sniff /app/sniff
VOLUME ["/app/run"]
EXPOSE 10090
ENTRYPOINT ["/app/echproxy"]
CMD ["-listen", "0.0.0.0:10090", "-fingerprint", "chrome", "-ca", "/app/run/ca.pem"]
