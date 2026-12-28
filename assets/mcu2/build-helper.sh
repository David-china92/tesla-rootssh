#!/bin/sh
set -eu
cd "$(dirname "$0")"
docker run --rm --platform linux/amd64 -v "$PWD:/src" -w /src/mcu2ctl-src \
  -e CGO_ENABLED=0 -e GOOS=linux -e GOARCH=amd64 golang:1.25-alpine \
  sh -c 'go test ./... && go build -trimpath -ldflags="-s -w" -o /src/mcu2ctl .'
echo "Built $PWD/mcu2ctl"
