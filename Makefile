SMF_APP     = smf
UPF_APP     = upf
SMFCTL_APP  = smfctl
BIN_DIR     = bin
PREFIX     ?= /opt/vectorcore
SYSCONFDIR ?= /etc
SYSTEMD_DIR ?= $(SYSCONFDIR)/systemd/system

GOCACHE    ?= /tmp/vectorcore-upf-gocache
GOMODCACHE ?= /tmp/vectorcore-upf-gomodcache
GOENV       = GOCACHE=$(GOCACHE) GOMODCACHE=$(GOMODCACHE)

VERSION    ?= 0.1.0
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS     = -X main.version=$(VERSION) -X main.buildDate=$(BUILD_DATE)

.PHONY: build generate tidy test vet verify clean install install-check uninstall

build: generate
	install -d $(BIN_DIR)
	$(GOENV) go build -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(SMF_APP)    ./cmd/vectorcore-smf
	$(GOENV) go build -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(UPF_APP)    ./cmd/vectorcore-upf
	$(GOENV) go build -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(SMFCTL_APP) ./cmd/vectorcore-smfctl

generate:
	$(GOENV) go generate ./internal/dataplane/... 2>/dev/null || true

tidy:
	$(GOENV) go mod tidy

test: generate
	$(GOENV) go test ./...

vet:
	$(GOENV) go vet ./...

verify: generate vet test
	$(GOENV) go build -buildvcs=false ./...

clean:
	rm -rf $(BIN_DIR)

install: build
	install -d $(DESTDIR)$(PREFIX)/bin
	install -d $(DESTDIR)$(PREFIX)/etc
	install -d $(DESTDIR)$(PREFIX)/log
	install -d $(DESTDIR)$(PREFIX)/docs
	install -d $(DESTDIR)$(SYSTEMD_DIR)
	install -m 0755 $(BIN_DIR)/$(SMF_APP)    $(DESTDIR)$(PREFIX)/bin/$(SMF_APP)
	install -m 0755 $(BIN_DIR)/$(UPF_APP)    $(DESTDIR)$(PREFIX)/bin/$(UPF_APP)
	install -m 0755 $(BIN_DIR)/$(SMFCTL_APP) $(DESTDIR)$(PREFIX)/bin/$(SMFCTL_APP)
	install -m 0644 configs/smf.yaml $(DESTDIR)$(PREFIX)/etc/smf.yaml
	install -m 0644 configs/upf.yaml $(DESTDIR)$(PREFIX)/etc/upf.yaml
	install -m 0644 deploy/systemd/vectorcore-smf.service $(DESTDIR)$(SYSTEMD_DIR)/vectorcore-smf.service
	install -m 0644 deploy/systemd/vectorcore-upf.service $(DESTDIR)$(SYSTEMD_DIR)/vectorcore-upf.service

install-check:
	test -x $(DESTDIR)$(PREFIX)/bin/$(SMF_APP)
	test -x $(DESTDIR)$(PREFIX)/bin/$(UPF_APP)
	test -x $(DESTDIR)$(PREFIX)/bin/$(SMFCTL_APP)
	test -f $(DESTDIR)$(PREFIX)/etc/smf.yaml
	test -f $(DESTDIR)$(PREFIX)/etc/upf.yaml
	test -f $(DESTDIR)$(SYSTEMD_DIR)/vectorcore-smf.service
	test -f $(DESTDIR)$(SYSTEMD_DIR)/vectorcore-upf.service

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(SMF_APP)
	rm -f $(DESTDIR)$(PREFIX)/bin/$(UPF_APP)
	rm -f $(DESTDIR)$(PREFIX)/bin/$(SMFCTL_APP)
	rm -f $(DESTDIR)$(PREFIX)/etc/smf.yaml
	rm -f $(DESTDIR)$(PREFIX)/etc/upf.yaml
	rm -f $(DESTDIR)$(SYSTEMD_DIR)/vectorcore-smf.service
	rm -f $(DESTDIR)$(SYSTEMD_DIR)/vectorcore-upf.service
