# syntax=docker/dockerfile:1.19@sha256:b6afd42430b15f2d2a4c5a02b919e98a525b785b1aaff16747d2f623364e39b6
# Copyright 2022 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

FROM golang:1.27.4-alpine3.23@sha256:f70850ef6ce341e8b6427f677049145d63c0b7ce002d4d7e3d464828b1b96dcd AS goroot

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS base
RUN apk add --no-cache \
    ca-certificates \
    git

# Allow git to run on mounted directories
RUN git config --global --add safe.directory '*'

COPY --from=goroot \
    --exclude=doc \
    --exclude=test \
    --exclude=**/testdata \
    --exclude=**/*_test.go \
    /usr/local/go /usr/local/go
RUN mkdir -p /go/src /go/bin && chmod 1777 /go /go/src /go/bin

ENV GOTOOLCHAIN=local
ENV GOPATH=/go
ENV PATH=/go/bin:/usr/local/go/bin:$PATH

FROM base AS cli
WORKDIR /

# Built binaries provided by goreleaser, under <os>/<arch>/
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/osv-scanner ./

ENTRYPOINT ["/osv-scanner"]

FROM base AS action
RUN apk add --no-cache bash

# Built binaries provided by goreleaser, under <os>/<arch>/
ARG TARGETPLATFORM
WORKDIR /root/
COPY ./$TARGETPLATFORM/osv-scanner-action ./osv-scanner
COPY ./$TARGETPLATFORM/osv-reporter ./
COPY ./exit_code_redirect.sh ./

ENV PATH="${PATH}:/root"

ENTRYPOINT ["bash", "/root/exit_code_redirect.sh"]
