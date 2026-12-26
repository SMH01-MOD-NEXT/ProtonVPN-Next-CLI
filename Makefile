# Detect number of processors for optimal build speed
NPROCS := $(shell nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1)

# Enable parallel execution in make
MAKEFLAGS += -j$(NPROCS)

# Go build flags for maximum compilation speed and smaller binaries (speeds up PyInstaller)
GO_LDFLAGS := -s -w
GO_BUILD_CMD := go build -p $(NPROCS) -ldflags="$(GO_LDFLAGS)" -trimpath
LINUX_GO_BUILD_CMD := CGO_ENABLED=0 $(GO_BUILD_CMD)

PREFIX ?= /usr
DESTDIR ?=
LIBDIR ?= $(PREFIX)/lib/pvpn-next
BINDIR ?= $(PREFIX)/bin

.PHONY: all build byedpi engine-test install clean windivert build-split-windows

all: build

build: byedpi
	GOOS=linux bash scripts/engine-go.sh build engine/pvpn-engine

# ciadpi, the local proxy of the ByeDPI API bypass. Needs a C compiler.
byedpi:
	bash scripts/byedpi.sh build engine/ciadpi

# Unit tests plus local AmneziaWG/WireGuard tunnel tests of the Throne engine.
engine-test:
	bash scripts/engine-go.sh vet
	bash scripts/engine-go.sh test -count=1

# Download the signed WinDivert driver used by the split-tunneling helper.
# Skipped silently when the files are already in place.
windivert:
	sh scripts/fetch-windivert.sh engine

build-split-windows: windivert
	cd engine && GOOS=windows GOARCH=amd64 $(GO_BUILD_CMD) -o pvpn-split.exe ./splitter

build-windows-docker:
	DOCKER_BUILDKIT=1 docker build --build-arg NPROCS=$(NPROCS) -f Dockerfile.windows --output dist/ .
	-docker run --rm -v $$(pwd):/app -w /app alpine chown -R $$(id -u):$$(id -g) dist/ build/ *.spec 2>/dev/null

build-windows:
	GOOS=windows GOARCH=amd64 bash scripts/engine-go.sh build engine/pvpn-engine.exe
	bash scripts/byedpi.sh build engine/ciadpi.exe
	$(MAKE) build-split-windows
	python3 -m venv .venv
	./.venv/bin/python -m ensurepip --upgrade
	./.venv/bin/python -m pip install pyinstaller
	./.venv/bin/python -m pip install -r requirements.txt
	./.venv/bin/python -m PyInstaller --noconfirm --onedir --name pvpn-next --icon=icon.ico --version-file version_info.txt --add-data "engine/pvpn-engine.exe:engine" --add-data "engine/wintun.dll:engine" --add-data "engine/pvpn-split.exe:engine" --add-data "engine/WinDivert.dll:engine" --add-data "engine/WinDivert64.sys:engine" --add-data "engine/ciadpi.exe:engine" --add-data "engine/ciadpi.LICENSE:engine" --collect-submodules pvpn_cli.split pvpn-next

build-linux-bin:
	GOOS=linux bash scripts/engine-go.sh build engine/pvpn-engine
	bash scripts/byedpi.sh build engine/ciadpi
	python3 -m venv .venv
	./.venv/bin/python -m ensurepip --upgrade
	./.venv/bin/python -m pip install pyinstaller
	./.venv/bin/python -m pip install -r requirements.txt
	./.venv/bin/python -m PyInstaller --noconfirm --onefile --name pvpn-next-linux --add-data "engine/pvpn-engine:engine" --add-data "engine/ciadpi:engine" --add-data "engine/ciadpi.LICENSE:engine" --collect-submodules pvpn_cli.split pvpn-next

install: build
	# Create directories
	install -d $(DESTDIR)$(LIBDIR)
	install -d $(DESTDIR)$(LIBDIR)/engine
	install -d $(DESTDIR)$(LIBDIR)/pvpn_cli
	install -d $(DESTDIR)$(BINDIR)
	install -d $(DESTDIR)$(PREFIX)/lib/systemd/system

	# Install Python modules and scripts
	install -m 755 pvpn-next $(DESTDIR)$(LIBDIR)/pvpn-next
	cp -r pvpn_cli/* $(DESTDIR)$(LIBDIR)/pvpn_cli/

	# Install compiled Go engine
	install -m 755 engine/pvpn-engine $(DESTDIR)$(LIBDIR)/engine/pvpn-engine

	# ByeDPI and its license
	install -m 755 engine/ciadpi $(DESTDIR)$(LIBDIR)/engine/ciadpi
	install -m 644 engine/ciadpi.LICENSE $(DESTDIR)$(LIBDIR)/engine/ciadpi.LICENSE

	# Create a symlink in the binary directory
	ln -sf $(LIBDIR)/pvpn-next $(DESTDIR)$(BINDIR)/pvpn-next

	# Install the restricted systemd networking broker. Package post-install
	# scripts create the pvpn-next group and enable the unit.
	sed 's|@LIBDIR@|$(LIBDIR)|g' packaging/pvpn-next-privileged.service.in \
		> $(DESTDIR)$(PREFIX)/lib/systemd/system/pvpn-next-privileged.service
	chmod 644 $(DESTDIR)$(PREFIX)/lib/systemd/system/pvpn-next-privileged.service

clean:
	rm -f engine/pvpn-engine engine/pvpn-engine.exe engine/pvpn-split.exe engine/ciadpi engine/ciadpi.exe engine/ciadpi.LICENSE
