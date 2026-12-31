# Single stage on purpose: the built SPA ships committed inside the package
# (src/stegolinopy/web/static), so installing the wheel needs no Node.
FROM python:3.12-slim-bookworm

COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
RUN pip install --no-cache-dir ".[web]"

EXPOSE 8765

# The library default bind is 127.0.0.1; the container must listen on 0.0.0.0
# to be reachable from the host. A non-loopback bind now requires
# STEGOLINOPYPY_WEB_PASSWORD (or --insecure) before the server starts, so an
# unauthenticated app is never exposed by accident — pass the password through
# the environment (docker-compose.yml does).
#
# LAN caveat: Docker's VM cannot reach the LAN at layer 2, so arpscan,
# discovery, and wol do not work in-container. Run natively (or use
# --network host on Linux) for LAN discovery; the container sweet spot is
# Linux-server deployment and the analysis dashboard.
CMD ["stegolinopy-web", "--host", "0.0.0.0"]