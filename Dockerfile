ARG BASE_IMAGE=docker.io/library/almalinux:9
ARG GO_IMAGE=docker.io/library/golang:1.25-alpine

FROM ${GO_IMAGE} AS builder

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o autosre ./cmd/autosre

# Agent Job image: autosre plus Claude Code from Anthropic's signed dnf repo.
# HOME and TMPDIR are /tmp, so a read-only root filesystem works when the Job
# mounts a writable volume there.
FROM ${BASE_IMAGE} AS agent

ARG CLAUDE_CODE_REPO_URL=https://downloads.claude.ai/claude-code/rpm/stable
ARG CLAUDE_CODE_GPG_KEY_URL=https://downloads.claude.ai/keys/claude-code.asc
ARG CLAUDE_CODE_GPG_FINGERPRINT=31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE
# empty installs the newest package in the repo's channel
ARG CLAUDE_CODE_VERSION=

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# hadolint ignore=DL3041
RUN set -eux; \
    curl -fsSL -o /tmp/claude-code.asc "${CLAUDE_CODE_GPG_KEY_URL}"; \
    keys=$(gpg --batch --with-colons --show-keys /tmp/claude-code.asc); \
    test "$(awk -F: '$1 == "pub"' <<<"${keys}" | wc -l)" -eq 1; \
    fpr=$(awk -F: '$1 == "fpr" { print $10; exit }' <<<"${keys}"); \
    test "${fpr}" = "${CLAUDE_CODE_GPG_FINGERPRINT}"; \
    rpm --import /tmp/claude-code.asc; \
    rm -f /tmp/claude-code.asc; \
    printf '[claude-code]\nname=Claude Code\nbaseurl=%s\nenabled=1\ngpgcheck=1\n' "${CLAUDE_CODE_REPO_URL}" \
      > /etc/yum.repos.d/claude-code.repo; \
    dnf install -y --setopt=install_weak_deps=False "claude-code${CLAUDE_CODE_VERSION:+-${CLAUDE_CODE_VERSION}}"; \
    dnf clean all; \
    rm -rf /var/cache/dnf /root/.gnupg; \
    echo 'autosre:x:65532:65532:autosre:/tmp:/bin/bash' >> /etc/passwd; \
    echo 'autosre:x:65532:' >> /etc/group

COPY --from=builder /build/autosre /usr/local/bin/autosre

ENV HOME=/tmp \
    TMPDIR=/tmp \
    DISABLE_AUTOUPDATER=1 \
    DISABLE_UPDATES=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1

USER 65532:65532
WORKDIR /tmp

ENTRYPOINT ["autosre"]

# Never pushed: building it runs the smoke test, so a failure fails the build.
FROM agent AS agent-test
RUN claude --version && autosre version

# Last stage, so a plain `docker build` (make docker) still builds the service image.
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /build/autosre /usr/local/bin/autosre

USER nonroot:nonroot
EXPOSE 8080

ENTRYPOINT ["autosre"]
