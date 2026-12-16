#!/usr/bin/env bash
# Build waf-proxy and companion binaries.
#
# Requires Go >= 1.26: go.mod declares go 1.26.0 (Go 1.25 is end-of-life and
# no longer receives standard-library security fixes).
# VectorScan build policy:
#   WAF_VECTORSCAN=auto      build native acceleration when libhs is available (default)
#   WAF_VECTORSCAN=required  require libhs/pkg-config and fail otherwise
#   WAF_VECTORSCAN=off       build portable Coraza-only fallback
# PKCS#11 HSM build policy (independent from VectorScan):
#   WAF_HSM_PKCS11=off       omit the native PKCS#11 provider (default)
#   WAF_HSM_PKCS11=auto      enable PKCS#11 when Linux+CGO compiler support exists
#   WAF_HSM_PKCS11=required  require an HSM-capable PKCS#11 build or fail
set -euo pipefail

cd "$(dirname "$0")"

echo "==> dependency-free root source-shape gate"
./tools/tests/test-go-root-shape.sh
python3 ./tools/tests/test-api12-source.py
python3 ./tools/tests/test-api3-source.py
python3 ./tools/tests/test-api4-source.py
python3 ./tools/tests/test-api5-source.py
python3 ./tools/tests/test-api61-source.py
python3 ./tools/tests/test-api62-source.py
python3 ./tools/tests/test-api63-source.py
python3 ./tools/tests/test-api64-source.py
python3 ./tools/tests/test-api71-source.py
python3 ./tools/tests/test-api72-source.py
python3 ./tools/tests/test-api73-source.py
python3 ./tools/tests/test-api74-source.py
python3 ./tools/tests/test-api8-source.py
python3 ./tools/tests/test-api8-post-audit-hardening-source.py
python3 ./tools/tests/test-production-control-plane-hardening-source.py
python3 ./tools/tests/test-code-duplication-review-source.py
python3 ./tools/tests/test-build-startup-blocker-fix-source.py
python3 ./tools/tests/test-tls-session-resumption-observability-source.py
python3 ./tools/tests/test-markdown-review-source.py
if [[ "$(uname -s)" == Linux ]]; then
  python3 -B ./tools/tests/test-e072-offline-maintenance.py
  python3 -B ./tools/tests/test-e072-package-admission.py
fi

VERSION="${VERSION:-$(date -u +%Y.%m.%d)}"
COMMIT="${COMMIT:-unknown}"
VECTOR_MODE="${WAF_VECTORSCAN:-auto}"
HSM_MODE="${WAF_HSM_PKCS11:-off}"

version_ge() {
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}
GO_VERSION="$(GOTOOLCHAIN=local go version 2>/dev/null | awk '{print $3}' | sed 's/^go//' || true)"
if [ -z "$GO_VERSION" ] || ! version_ge "$GO_VERSION" "1.26.0"; then
  echo "!! Go >= 1.26.0 is required by go.mod (found ${GO_VERSION:-unavailable})" >&2
  exit 1
fi

case "$VECTOR_MODE" in
  auto|required|off) ;;
  *) echo "!! WAF_VECTORSCAN must be auto, required, or off" >&2; exit 1 ;;
esac
case "$HSM_MODE" in
  auto|required|off) ;;
  *) echo "!! WAF_HSM_PKCS11 must be auto, required, or off" >&2; exit 1 ;;
esac

VECTOR_TAGS=""
VECTOR_CGO=0
if [ "$VECTOR_MODE" != "off" ]; then
  if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists libhs; then
    VECTOR_TAGS="vectorscan"
    VECTOR_CGO=1
    echo "==> VectorScan native build: $(pkg-config --modversion libhs 2>/dev/null || echo libhs)"
  elif [ "$VECTOR_MODE" = "required" ]; then
    echo "!! VectorScan required but pkg-config/libhs was not found" >&2
    exit 1
  else
    echo "==> VectorScan native library unavailable; building Coraza-only fallback"
  fi
fi

HSM_TAGS=""
if [ "$HSM_MODE" != "off" ]; then
  if [ "$(go env GOOS)" = "linux" ] && command -v "${CC:-cc}" >/dev/null 2>&1; then
    HSM_TAGS="pkcs11"
    echo "==> PKCS#11 HSM provider build: enabled (runtime module is dlopen-loaded and must pass module-path policy)"
  elif [ "$HSM_MODE" = "required" ]; then
    echo "!! PKCS#11 HSM support required but Linux+CGO compiler support is unavailable" >&2
    exit 1
  else
    echo "==> PKCS#11 HSM build prerequisites unavailable; provider remains disabled"
  fi
fi

BUILD_TAGS="$VECTOR_TAGS"
if [ -n "$HSM_TAGS" ]; then
  if [ -n "$BUILD_TAGS" ]; then BUILD_TAGS="$BUILD_TAGS,$HSM_TAGS"; else BUILD_TAGS="$HSM_TAGS"; fi
fi
BUILD_CGO=0
if [ -n "$BUILD_TAGS" ]; then BUILD_CGO=1; fi

SOURCE_MANIFEST_BEFORE=$(python3 -B tools/source_manifest.py --root . --digest-only)
BUILD_STARTED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)

echo "==> go mod tidy -diff (dependency files must already be canonical)"
go mod tidy -diff

echo "==> go vet"
if [ -n "$BUILD_TAGS" ]; then
  CGO_ENABLED="$BUILD_CGO" go vet -tags "$BUILD_TAGS" ./...
else
  CGO_ENABLED=0 go vet ./...
fi

echo "==> go test"
if [ -n "$BUILD_TAGS" ]; then
  CGO_ENABLED="$BUILD_CGO" go test -tags "$BUILD_TAGS" ./...
  echo "==> go test -race (CGO/native capability path + Coraza)"
  CGO_ENABLED=1 go test -race -tags "$BUILD_TAGS" ./...
else
  CGO_ENABLED=0 go test ./...
  echo "==> go test -race (portable Coraza path)"
  CGO_ENABLED=1 go test -race ./...
fi

echo "==> real Coraza transaction truth gate"
CGO_ENABLED=1 go test -tags realcoraza -run 'TestRealCoraza' ./...

if [ -n "$VECTOR_TAGS" ]; then
  VECTORSCAN_VERSION="$(pkg-config --modversion libhs 2>/dev/null || echo unknown)"
else
  VECTORSCAN_VERSION="not-linked"
fi
case "${VECTOR_TAGS:+vectorscan}:${HSM_TAGS:+pkcs11}" in
  vectorscan:pkcs11) BUILD_VARIANT="native-vectorscan-pkcs11" ;;
  vectorscan:)       BUILD_VARIANT="native-vectorscan" ;;
  :pkcs11)           BUILD_VARIANT="coraza-pkcs11" ;;
  :)                  BUILD_VARIANT="portable-coraza" ;;
esac

echo "==> building waf-proxy ${VERSION} (${BUILD_VARIANT})"
BUILD_ARGS=(-trimpath -ldflags "-s -w -X main.buildVersion=${VERSION} -X main.buildCommit=${COMMIT}" -o waf-proxy)
if [ -n "$BUILD_TAGS" ]; then
  CGO_ENABLED="$BUILD_CGO" go build -tags "$BUILD_TAGS" "${BUILD_ARGS[@]}" .
else
  CGO_ENABLED=0 go build "${BUILD_ARGS[@]}" .
fi

echo "==> building waf-tlsfront ${VERSION}"
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.buildVersion=${VERSION} -X main.buildCommit=${COMMIT}" \
  -o waf-tlsfront ./cmd/waf-tlsfront

echo "==> building wafctl ${VERSION}"
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=${VERSION}" \
  -o wafctl ./cmd/wafctl

echo
printf 'built:\n'
ls -lh waf-proxy waf-tlsfront wafctl
SOURCE_MANIFEST_AFTER=$(python3 -B tools/source_manifest.py --root . --digest-only)
[[ "$SOURCE_MANIFEST_BEFORE" == "$SOURCE_MANIFEST_AFTER" ]] || { echo "ERROR: source changed during build" >&2; exit 1; }
python3 - "$VERSION" "$COMMIT" "$BUILD_VARIANT" "$GO_VERSION" "$VECTORSCAN_VERSION" "${HSM_TAGS:+enabled}" "$SOURCE_MANIFEST_BEFORE" "$SOURCE_MANIFEST_AFTER" "$BUILD_STARTED_AT" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" <<'PY2'
import hashlib,json,pathlib,sys
version,commit,variant,gov,vs,hsm,before,after,started,finished=sys.argv[1:]
files=[]
for name in ("waf-proxy","waf-tlsfront","wafctl"):
 p=pathlib.Path(name); h=hashlib.sha256(p.read_bytes()).hexdigest(); files.append({"name":name,"sha256":h,"size":p.stat().st_size})
artifact_type="NATIVE_BINARY" if variant != "portable-coraza" else "PORTABLE_BINARY"
links=[]
if "vectorscan" in variant: links.append("DYNAMIC_LIBHS_REQUIRED_AT_RUNTIME")
else: links.append("NO_LIBHS_LINK")
if hsm == "enabled": links.append("PKCS11_DLOPEN_RUNTIME_WHEN_CONFIGURED")
obj={"schema_version":2,"version":version,"commit":commit,"artifact_type":artifact_type,"build_variant":variant,"go_version":gov,"coraza_version":"v3.8.1","vectorscan_version":vs,"hsm_pkcs11_enabled":hsm=="enabled","linkage_expectation":";".join(links),"binaries":files,"source_manifest_sha256":before,"source_manifest_after_sha256":after,"started_at":started,"finished_at":finished}
pathlib.Path("BUILD_PROVENANCE.json").write_text(json.dumps(obj,indent=2,sort_keys=True)+"\n",encoding="utf-8")
pathlib.Path("BUILD_SHA256SUMS.txt").write_text("".join(f"{x['sha256']}  {x['name']}\n" for x in files),encoding="utf-8")
PY2
printf '\nbuild variant: %s\n' "$BUILD_VARIANT"
printf 'provenance: BUILD_PROVENANCE.json, BUILD_SHA256SUMS.txt\n'
printf '\nNext: sudo ./install.sh\n'
