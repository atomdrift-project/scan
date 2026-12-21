# OCI container image targets (melange + apko).
#
# File artifacts:
#   out/oci/atomscan-oss.oci.tar       Multi-arch (x86_64 + aarch64) OCI layout archive (OSS feed)
#   out/oci/atomscan-zero-day.oci.tar  Multi-arch (x86_64 + aarch64) OCI layout archive (zero-day feed; needs SCAN_TOKEN)
#   out/oci/atomscan-oss-host.tar      Host-arch Docker tarball for `docker load` / `minikube image load`
#
# Key overrides:
#   OCI_BUILD_DIR     Persistent cache dir for melange APKs, signing key, and rules data (default: build/oci)
#   OCI_SIGNING_KEY   Persistent melange RSA key (default: $(OCI_BUILD_DIR)/melange.rsa)
#   OCI_ARCHS         Comma-separated Wolfi archs (default: x86_64,aarch64 for multi; host arch for oci-local)
#   OCI_SMOKE         Set to 1 to run offline docker/podman smoke test on oci-local (default: 1)

OCI_OUT_DIR     ?= $(OUT_DIR)/oci
OCI_BUILD_DIR   ?= build/oci
OCI_SMOKE       ?= 1

OCI_OSS_TAR     := $(OCI_OUT_DIR)/atomscan-oss.oci.tar
OCI_ZERODAY_TAR := $(OCI_OUT_DIR)/atomscan-zero-day.oci.tar
OCI_LOCAL_TAR   := $(OCI_OUT_DIR)/atomscan-oss-host.tar

OCI_TEMPLATES   := packaging/oci/atomscan.melange.yaml.in \
                   packaging/oci/atomscan-prebuilt.melange.yaml.in \
                   packaging/oci/data.melange.yaml.in \
                   packaging/oci/apko.yaml.in \
                   packaging/oci/build.sh

.PHONY: oci oci-oss oci-zero-day oci-local oci-clean

# Always delegate to build.sh, which maintains fine-grained per-APK content stamps
# and refreshes live rules/models/bloom/nsrl manifests via `atomscan rules update`.
$(OCI_OSS_TAR): FORCE $(OCI_TEMPLATES)
	OCI_BUILD_DIR="$(OCI_BUILD_DIR)" sh packaging/oci/build.sh \
		--feed oss --mode multi --out "$@"

$(OCI_ZERODAY_TAR): FORCE $(OCI_TEMPLATES)
	OCI_BUILD_DIR="$(OCI_BUILD_DIR)" sh packaging/oci/build.sh \
		--feed zero-day --mode multi --out "$@"

$(OCI_LOCAL_TAR): FORCE $(OCI_TEMPLATES)
	OCI_BUILD_DIR="$(OCI_BUILD_DIR)" sh packaging/oci/build.sh \
		--feed oss --mode host --out "$@" $(if $(filter 1,$(OCI_SMOKE)),--smoke,)

oci-oss: $(OCI_OSS_TAR)

oci-zero-day: $(OCI_ZERODAY_TAR)

oci-local: $(OCI_LOCAL_TAR)

oci: oci-oss
	@if [ -n "$$SCAN_TOKEN" ]; then \
		$(MAKE) --no-print-directory oci-zero-day; \
	else \
		echo "Skipping oci-zero-day (set SCAN_TOKEN to also build the zero-day image)"; \
	fi

oci-clean:
	rm -rf "$(OCI_OUT_DIR)" "$(OCI_BUILD_DIR)"

.PHONY: FORCE
FORCE:
