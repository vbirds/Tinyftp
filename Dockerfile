# Development / test image for Tinyftpd (Linux only: uses sendfile, capabilities, shadow)
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake libcrypt-dev python3 whois ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /work
