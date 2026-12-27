# The app image (cloud, infra/): one image for the API, the chat page, the tool gateway, the five tool servers and
# the researcher agent; each pod starts it with its own command (deploy/chart). Built for arm64 (Graviton) by
# .github/workflows/release.yml, scanned by Trivy, signed with Cosign; Kyverno admits it only with that signature.
# Base: python:3.13-slim pinned by digest (the same digest the sandbox and CI use).
ARG PYTHON_IMAGE=python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534

FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY requirements.lock /tmp/requirements.lock
RUN pip install --only-binary :all: --require-hashes -r /tmp/requirements.lock \
    && pip uninstall -y pip   # last use: nothing installs packages later
WORKDIR /app
COPY services/ services/
COPY seed/ seed/
COPY manifests/ manifests/
# The embedding model and the injection detector are baked in at the revisions and checksums pinned in
# manifests/release.json, so pods never download a model at start-up (and HuggingFace is not on the cluster's allowed
# egress list). A model without a pin stops the build.
RUN for model in BAAI/bge-small-en-v1.5 Horizon-Labs/prompt-injection-guard-base; do \
      MODEL_PROVIDER=scripted python -c "import sys; from services import integrity; folder = integrity.download_pinned(sys.argv[1], '/app/.cache/fastembed'); integrity.verify_model_folder(sys.argv[1], folder)" "$model" || exit 1; \
    done

FROM ${PYTHON_IMAGE}
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp \
    EMBEDDING_CACHE_DIR=/app/.cache/fastembed INTEGRITY_MODE=enforce ORT_DISABLE_TELEMETRY=1
# No package installer in the running image: an attacker can't use it, and pip carries old copies of other packages
# (msgpack, setuptools, urllib3) that the Trivy scan rightly reports.
RUN rm -rf /usr/local/lib/python3.13/site-packages/pip* /usr/local/lib/python3.13/ensurepip /usr/local/bin/pip*
RUN groupadd --system --gid 10001 app && useradd --system --uid 10001 --gid app --no-create-home app
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY --from=build /app/.cache /app/.cache
COPY services/ services/
COPY seed/ seed/
COPY manifests/ manifests/
COPY .streamlit/ .streamlit/
# Code is root-owned and read-only for the app user; pods also run with a read-only root filesystem.
USER 10001:10001
EXPOSE 8500
CMD ["uvicorn", "services.api.main:app", "--host", "0.0.0.0", "--port", "8500"]
