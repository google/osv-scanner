#!/usr/bin/env bash

set -e

CGO_ENABLED="${CGO_ENABLED:-0}" go build ./cmd/osv-scanner/
