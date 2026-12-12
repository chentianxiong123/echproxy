# echproxy 构建流程
#
#   make build     构建 echproxy + sniff
#   make test      单元测试
#   make check     fmt-check + vet + test
#   make run       本地跑（127.0.0.1:10090）
#   make release   交叉编译到 dist/

SHELL   := /bin/bash
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X main.version=$(VERSION)
GO      ?= go

.PHONY: all build test e2e verify-deploy verify-deploy-clone vet fmt fmt-check check clean run release docker help

all: build

build:
	@mkdir -p run
	$(GO) build -ldflags "$(LDFLAGS)" -o run/echproxy ./cmd/echproxy
	$(GO) build -ldflags "$(LDFLAGS)" -o run/sniff ./cmd/sniff
	@echo "==> run/echproxy, run/sniff"

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w $$(find . -name '*.go')

fmt-check:
	@out=$$(gofmt -l $$(find . -name '*.go')); \
	if [ -n "$$out" ]; then echo "需要 gofmt:"; echo "$$out"; exit 1; fi

check: fmt-check vet test
	@echo "==> all checks passed"

clean:
	rm -rf run dist

## e2e: 协议级端到端测试（需先启动节点）
e2e:
	@command -v node >/dev/null 2>&1 || { echo "需要 node"; exit 1; }
	node e2e/proxy-smoke.mjs http://127.0.0.1:10090

## verify-deploy: 部署链路验收（复制/克隆 → 构建 → systemd 拉起 → 崩溃恢复）
verify-deploy:
	./deploy/scripts/verify-deploy.sh

## verify-deploy-clone: 同上，但从 GitHub 重新克隆
verify-deploy-clone:
	./deploy/scripts/verify-deploy.sh --clone

## run: 本地启动节点
run: build
	./run/echproxy -listen 127.0.0.1:10090 -fingerprint chrome -ca run/ca.pem -max-concurrent 32

## release: 交叉编译到 dist/
release:
	@mkdir -p dist
	for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do \
		GOOS="$${t%/*}" GOARCH="$${t#*/}" CGO_ENABLED=0 \
		$(GO) build -ldflags "$(LDFLAGS)" -o "dist/echproxy-$${t%/*}-$${t#*/}" ./cmd/echproxy || exit 1; \
	done
	@echo "==> dist/"

## docker: 构建镜像
docker:
	docker build -t echproxy:$(VERSION) -t echproxy:latest .

help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## //'
