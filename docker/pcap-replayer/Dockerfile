FROM ubuntu:22.04

RUN apt-get update && \
    apt-get install -y \
    tcpreplay \
    tcpdump \
    iproute2 \
    procps && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

CMD ["tail", "-f", "/dev/null"]
