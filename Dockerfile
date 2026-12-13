FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /app crossfeed

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY crossfeed ./crossfeed
RUN pip install --no-cache-dir .
COPY deploy/high-entrypoint.sh /usr/local/bin/high-entrypoint
RUN chmod 0755 /usr/local/bin/high-entrypoint \
    && mkdir -p /app/var \
    && chown crossfeed:crossfeed /app/var

USER crossfeed
ENTRYPOINT ["crossfeed"]
