# Reproducible image: liboqs 0.16.0 at commit 5a1a854b0dc9, then this demo.
# scripts/build-liboqs.sh refuses to continue if that tag does not resolve
# to the pinned commit.

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OQS_INSTALL_PATH=/opt/liboqs \
    LD_LIBRARY_PATH=/opt/liboqs/lib \
    PYOQS_VERSION=0.16.0 \
    PATH=/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        git \
        libssl-dev \
        ninja-build \
        python3 \
        python3-pip \
        python3-venv \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip

COPY scripts/build-liboqs.sh /tmp/build-liboqs.sh
RUN chmod +x /tmp/build-liboqs.sh && /tmp/build-liboqs.sh /opt/liboqs

WORKDIR /app
COPY . /app
RUN pip install -e ".[dev]"

CMD ["pytest", "-q"]
