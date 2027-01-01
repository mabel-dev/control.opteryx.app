FROM python:3.14-slim

# Create a non-root user 'norris'
RUN useradd --create-home norris
WORKDIR /home/norris

# Install build deps
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends build-essential gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy project pyproject from the build context (repository root) and install with uv.
# NOTE: Run this from the repository root so `pyproject.toml` is available in the
# build context. Example:
#   docker build -f Dockerfile -t opteryx-control .
COPY pyproject.toml ./pyproject.toml
# install uv, create .venv, and `uv pip install` the dependencies from pyproject.toml
# The Opteryx packages come from Artifact Registry ([tool.uv.index]), which needs a Google
# token: pass one as a BuildKit secret, so it is never in a layer or the image's history -
#   GAR_TOKEN="$(gcloud auth print-access-token)" docker build --secret id=gar_token,env=GAR_TOKEN .
# --compile-bytecode, and compileall for ./app below: without them every new instance
# compiles the Python it imports before it can serve.
RUN --mount=type=secret,id=gar_token,required=true \
    pip install --no-cache-dir uv && \
    uv venv && \
    UV_INDEX_OPTERYX_WHEELS_USERNAME=oauth2accesstoken \
    UV_INDEX_OPTERYX_WHEELS_PASSWORD="$(cat /run/secrets/gar_token)" \
    uv pip install --no-cache --compile-bytecode -r pyproject.toml || \
    (echo "uv pip install failed; ensure pyproject.toml is present and valid in the build context" && exit 1)

# Copy service code
COPY app ./app
RUN .venv/bin/python -m compileall -q app && chown -R norris:norris /home/norris
USER norris

ENV PATH=/home/norris/.venv/bin:$PATH
ENV PORT=8080
# On SIGSEGV (or SIGABRT/SIGBUS/SIGFPE/SIGILL), dump every thread's Python-level
# stack to stderr before the process dies. Cloud Run already captures stderr as
# container logs, so this turns a bare "Segmentation fault" into a traceback
# pointing at the Python frame running in every thread at the moment of the
# crash. Native (C++) frames still won't show. Diagnostic only.
ENV PYTHONFAULTHANDLER=1
EXPOSE 8080

# `app.preflight` runs FIRST and short-circuits the `&&`: it probes every
# dependency and exits non-zero if one is unreachable, so Cloud Run fails the
# revision and traffic stays on the one already serving. It cannot be only the
# ASGI lifespan -- the server's supervisor binds the socket in the parent and
# respawns dead children, so the port stays open. See app/preflight.py.
CMD python -m app.preflight && exec uvicorn app.main:service --host 0.0.0.0 --port $PORT --limit-max-requests 2048
