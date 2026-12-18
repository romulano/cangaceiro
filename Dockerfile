FROM golang:1.23-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget unzip nmap netcat-openbsd dnsutils iputils-ping \
      whois jq ripgrep git \
    && rm -rf /var/lib/apt/lists/*

# nuclei (ProjectDiscovery) — scanner por templates. O binário vai para nuclei.real;
# o wrapper /usr/local/bin/nuclei (instalado abaixo) o prende ao proxy do cangaceiro.
# Versão fixa + checksum para build reprodutível (o build já usa rede no apt acima).
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
RUN set -eux; \
    curl -fsSL -o /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip"; \
    echo "${NUCLEI_SHA256}  /tmp/nuclei.zip" | sha256sum -c -; \
    unzip -o /tmp/nuclei.zip -d /tmp/nuclei; \
    install -m 0755 /tmp/nuclei/nuclei /usr/local/bin/nuclei.real; \
    rm -rf /tmp/nuclei /tmp/nuclei.zip; \
    /usr/local/bin/nuclei.real -version

WORKDIR /src
COPY . .
RUN GOFLAGS=-buildvcs=false CGO_ENABLED=0 go build -o /usr/local/bin/cangaceiro ./cmd/cangaceiro
RUN install -m 0755 docker/nuclei-wrapper.sh /usr/local/bin/nuclei

WORKDIR /app
VOLUME ["/app/data", "/app/work"]
EXPOSE 8799
ENTRYPOINT ["cangaceiro"]
CMD ["-serve", "-auto", "-addr", "0.0.0.0:8799"]
