# A small image that runs `awaf watch` as an ordinary user on a read-only disk (2026-12-27)
FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv

FROM python:3.12.16-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_NO_CACHE=1 UV_PYTHON=/usr/local/bin/python3.12 UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE hatch_build.py ./
COPY tools/build-packages.txt tools/
COPY awaf awaf
RUN uv build --wheel --build-constraints /src/tools/build-packages.txt --require-hashes -o /files \
 && uv export --locked --no-dev --no-emit-project --no-header -q -o /files/packages.txt \
 && uv venv /opt/awaf \
 && uv pip install --python /opt/awaf --require-hashes -r /files/packages.txt \
 && uv pip install --python /opt/awaf --no-deps --no-index /files/*.whl
COPY deploy/health.py /opt/awaf/health.py

FROM python:3.12.16-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
ARG VERSION=unknown REVISION=unknown
LABEL org.opencontainers.image.title="awaf" \
      org.opencontainers.image.description="Watches AWS WAF logs, read only, and suggests rules that only count" \
      org.opencontainers.image.source="https://github.com/ishankbahl/autonomous-waf" \
      org.opencontainers.image.documentation="https://github.com/ishankbahl/autonomous-waf/blob/main/docs/CONTAINER.md" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION" \
      org.opencontainers.image.base.name="docker.io/library/python:3.12.16-slim-trixie"
# Nothing is installed at run time, so pip would only be a tool for an intruder.
RUN rm -rf /usr/local/lib/python3.12/site-packages/pip* /usr/local/lib/python3.12/ensurepip /usr/local/bin/pip* \
 && install -d -o 10001 -g 10001 -m 0700 /data
COPY --from=build /opt/awaf /opt/awaf
# PYTHONSAFEPATH: the data folder can be written to, so Python must never load code from it.
ENV HOME=/data PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 PYTHONSAFEPATH=1
WORKDIR /data
# ECS gives a volume the owner and rights that the image has here.
VOLUME ["/data", "/tmp"]
USER 10001:10001
# Python ignores the usual stop signal when it is process 1. awaf stops cleanly on Ctrl+C, which is this one.
STOPSIGNAL SIGINT
HEALTHCHECK --interval=5m --timeout=20s --start-period=5m --retries=3 CMD ["/opt/awaf/bin/python", "-I", "/opt/awaf/health.py"]
ENTRYPOINT ["/opt/awaf/bin/awaf"]
CMD ["watch", "--yes"]
