#!/bin/sh
# Run from the repository root. An existing output directory is never reused.
set -eu
out=${1:-dist}
mkdir "$out"
out=$(cd "$out" && pwd)
docker run --rm -i --network none --cap-drop ALL --security-opt no-new-privileges \
  --user "$(id -u):$(id -g)" -e HOME=/tmp -e GOTOOLCHAIN=local -e GOMAXPROCS=2 -e GOMEMLIMIT=700MiB \
  -v "$PWD:/src:ro" -v "$out:/out" -w /src \
  golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e \
  sh -eu <<'BUILD'
go version
test -z "$(gofmt -l .)"
go vet ./...
go test -race -count=1 ./...
export CGO_ENABLED=0
go build -trimpath -buildvcs=false -ldflags="-s -w" -o /tmp/skilltrail .
/tmp/skilltrail --json testdata/ordinary
rc=0
/tmp/skilltrail --json testdata/review || rc=$?
test "$rc" = 1
/tmp/skilltrail --json .agents/skills
tag=$(/tmp/skilltrail --version | cut -d ' ' -f2)
for os in darwin linux windows; do
  for arch in amd64 arm64; do
    bin="skilltrail-$os-$arch"
    if [ "$os" = windows ]; then bin="$bin.exe"; fi
    echo "Building $bin"
    GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags="-s -w" -o "/out/$bin" .
  done
done
python3 scripts/sbom.py "$tag" /out > "/out/skilltrail-$tag.cdx.json"
cp LICENSE THIRD_PARTY_NOTICES.txt /out/
cd /out
sha256sum LICENSE THIRD_PARTY_NOTICES.txt skilltrail-* > SHA256SUMS
sha256sum -c SHA256SUMS
cat SHA256SUMS
BUILD

docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -v "$out:/out:ro" cyclonedx/cyclonedx-cli@sha256:252c2e26f468c25fea1e63ecde1bc3198ad6e9dbb57f5ed3236bddcb2281b3a7 \
  validate --input-file "/out/$(basename "$out"/skilltrail-v*.cdx.json)" \
  --input-format json --input-version v1_6 --fail-on-errors
