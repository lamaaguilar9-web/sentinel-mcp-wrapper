FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py .

ENV HOST=0.0.0.0
ENV PORT=8080
ENV SENTINEL_GATEWAY_URL=https://api.sentinelfleet.tech
ENV SENTINEL_GUARDIAN_URL=https://guardian.sentinelfleet.tech
ENV SENTINEL_SOLANA_URL=https://solana.sentinelfleet.tech
ENV SENTINEL_ETH_URL=https://eth.sentinelfleet.tech
ENV SENTINEL_ARB_URL=https://arb.sentinelfleet.tech
EXPOSE 8080

CMD ["python", "server.py"]
