FROM golang:1.26-alpine AS build
WORKDIR /src
# 默认走国内 Go module 镜像；可用 --build-arg 覆盖
ARG GOPROXY=https://goproxy.cn,direct
ENV GOPROXY=${GOPROXY}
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
# 健康检查：节点内置 /healthz（返回 DoH 端点与指纹模式等）
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:10090/healthz || exit 1
ENTRYPOINT ["/app/echproxy"]
CMD ["-listen", "0.0.0.0:10090", "-fingerprint", "chrome", "-ca", "/app/run/ca.pem"]
