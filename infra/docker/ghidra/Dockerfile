
FROM eclipse-temurin:25-jdk-noble

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    wget unzip ca-certificates python3 && \
    rm -rf /var/lib/apt/lists/*

ARG GHIDRA_VERSION=12.2
ARG GHIDRA_DATE=20261016
ARG GHIDRA_SHA256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67

RUN wget -O /tmp/ghidra.zip \
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip" && \
    echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - && \
    mkdir -p /opt/ghidra && \
    unzip -q /tmp/ghidra.zip -d /opt/ghidra && \
    rm /tmp/ghidra.zip

RUN useradd -m -u 10001 analyzer && \
    mkdir -p /analysis/output /analysis/projects && \
    chown -R analyzer:analyzer /analysis

COPY worker.py /analysis/worker.py

USER analyzer
WORKDIR /analysis

CMD ["python3", "/analysis/worker.py"]
