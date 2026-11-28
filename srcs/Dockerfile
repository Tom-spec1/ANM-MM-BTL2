FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 nftables wireguard-tools curl python3 ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /lab
COPY entry.py /lab/entry.py
ENTRYPOINT ["python3", "/lab/entry.py"]
