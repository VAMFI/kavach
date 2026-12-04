# All-in-one non-root defensive scanner suite for repo, remote web, OCSF, and SARIF audits.
# NOTE: Host OS checks (`kavach audit-host`, `lynis`) require native Linux host execution, not a non-root container.
FROM python:3.12-slim

ARG TARGETARCH
ARG TRIVY_VERSION=0.77.0
ARG GITLEAKS_VERSION=8.30.1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      dnsutils \
      git \
      openssl \
      procps \
      testssl.sh \
    && rm -rf /var/lib/apt/lists/*

# Install pinned Aqua Trivy tarball with verified SHA-256 checksum
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) TRIVY_ARCH="Linux-64bit"; TRIVY_SHA="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6" ;; \
      arm64) TRIVY_ARCH="Linux-ARM64"; TRIVY_SHA="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595" ;; \
      *) echo "Unsupported arch: ${TARGETARCH}"; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TRIVY_ARCH}.tar.gz" -o /tmp/trivy.tgz; \
    echo "${TRIVY_SHA}  /tmp/trivy.tgz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy; \
    rm -f /tmp/trivy.tgz

# Install pinned Gitleaks tarball with verified SHA-256 checksum
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) GL_ARCH="linux_x64"; GL_SHA="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" ;; \
      arm64) GL_ARCH="linux_arm64"; GL_SHA="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080" ;; \
      *) echo "Unsupported arch: ${TARGETARCH}"; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${GL_ARCH}.tar.gz" -o /tmp/gitleaks.tgz; \
    echo "${GL_SHA}  /tmp/gitleaks.tgz" | sha256sum -c -; \
    tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks; \
    rm -f /tmp/gitleaks.tgz

WORKDIR /app
COPY pyproject.toml README.md LICENSE SECURITY.md ./
COPY src ./src
RUN pip install --no-cache-dir . \
    && useradd --uid 10001 --create-home --shell /bin/bash kavach

USER kavach
WORKDIR /workspace
ENTRYPOINT ["kavach"]
CMD ["--help"]
