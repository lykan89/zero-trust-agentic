# The app image (cloud, infra/): one image for the API, the chat page, the tool gateway, the five tool servers and
# the researcher agent; each pod starts it with its own command (deploy/chart). Built for arm64 (Graviton) by
# .github/workflows/release.yml, scanned by Trivy, signed with Cosign; Kyverno admits it only with that signature.
# Base: python:3.13-slim pinned by digest (the same digest the sandbox and CI use).
ARG PYTHON_IMAGE=python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt
WORKDIR /app
COPY services/ services/
COPY seed/ seed/
COPY manifests/ manifests/
# The embedding model is baked in at the revision and checksums pinned in manifests/release.json, so pods never
# download a model at start-up (and HuggingFace is not on the cluster's allowed egress list).
RUN MODEL_PROVIDER=scripted python -c "from services import integrity; integrity.download_pinned('BAAI/bge-small-en-v1.5', '/app/.cache/fastembed')"

FROM ${PYTHON_IMAGE}
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp \
    EMBEDDING_CACHE_DIR=/app/.cache/fastembed INTEGRITY_MODE=enforce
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
