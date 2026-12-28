"""Settings read from the environment (.env in the repo root for local runs), checked when the app starts.

Every setting is a typed field of `Settings` (pydantic-settings), with
allowed values and ranges. A typo in a port, URL, provider name or number used to show up later as an error
mid-request, or not at all (KB_MIN_SIMILARITY=0,55 silently fell back, AGENT_MODE=plna ran react); now the API,
the UI, the tool gateway and every command refuse to start and name each bad setting:

    Bad settings (in .env or the environment); nothing was started:
      - KB_MIN_SIMILARITY='0,55': Input should be a valid number, unable to parse string as a number
      - AGENT_MODE='plna': Input should be 'react' or 'plan'

An empty value means the default, as before (OPENAI_TEMPERATURE is the one exception: empty means "do not send a
temperature"). Every field is also a module attribute, so code keeps reading config.KB_MIN_SIMILARITY; a few
modules read their own optional settings with env() when they need them (SANDBOX_*, INTEGRITY_MODE, MCP_*_URL,
A2A_*), and those are checked here at startup too. Secrets still sit in .env until Vault holds them (F10).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Literal, NamedTuple
from urllib.parse import urlparse

from dotenv import load_dotenv
from pydantic import Field, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

load_dotenv()   # into os.environ, so libraries that read it themselves (logfire's LOGFIRE_TOKEN) see .env too

REPO_ROOT = Path(__file__).resolve().parents[1]


def env(name: str, default: str = "") -> str:
    return os.getenv(name, default)


def _url(value: str, schemes: tuple[str, ...] = ("http", "https")) -> str:
    """'' stays '' (not set); anything else must be an absolute URL with one of `schemes` and a host."""
    if value == "":
        return value
    parts = urlparse(value)
    if parts.scheme not in schemes or not parts.netloc or any(c.isspace() for c in value):
        raise ValueError(f"must be a URL starting with {' or '.join(s + '://' for s in schemes)} and a host")
    return value


PG = ("postgresql", "postgres")
OnOff = Literal["on", "off"]
URL_FIELDS = ("OPENAI_BASE_URL", "MODEL_GATEWAY_URL", "EVAL_JUDGE_BASE_URL", "OPA_URL", "API_URL", "MAILPIT_URL",
              "EMBEDDING_BASE_URL", "KEYCLOAK_URL", "KEYCLOAK_PUBLIC_URL", "KEYCLOAK_REDIRECT_URI", "TOOL_GATEWAY_URL",
              "AGENT_CLIENT_ID", "VAULT_ADDR", "MCP_KB_SEARCH_URL", "MCP_TICKETS_URL", "MCP_EMAIL_URL",
              "MCP_CODE_RUNNER_URL", "MCP_WEB_URL", "A2A_WEB_RESEARCHER_URL", "FIRECRAWL_URL", "TRUSTED_MODEL_BASE_URL",
              "TOKEN_SERVICE_URL", "APPROVAL_PAGE_URL")
LOWERCASE_FIELDS = ("MODEL_PROVIDER", "AGENT_MODE", "PII_SCAN", "EMBEDDING_PROVIDER", "CHECKPOINTER",
                    "KB_RERANK", "TRACE_CONTENT", "SEMANTIC_CACHE", "INTEGRITY_MODE", "LOGFIRE_CONSOLE",
                    "MODEL_FALLBACK_PROVIDER", "GUARDRAIL_PROVIDER", "SANDBOX_BACKEND", "VAULT_IDENTITY", "AUDIT_KEY",
                    "WEB_RESEARCH", "INJECTION_MODEL", "AUDIT_STDOUT", "OPENAI_CLEARED_FOR", "EMBEDDING_CLEARED_FOR",
                    "EMAIL_PASSKEYS")
# Settings that were renamed. Settings the class does not know are ignored, so a value left under the old name would
# silently do nothing: refuse to start instead.
RENAMED = {"A2A_KB_RESEARCHER_URL": "A2A_WEB_RESEARCHER_URL", "A2A_KB_RESEARCHER_MODEL": "A2A_WEB_RESEARCHER_MODEL"}


class LocalModel(NamedTuple):
    source: str      # the repository with the ONNX files that fastembed reads
    revision: str    # the commit of it that was measured; the signed manifest pins its files
    floor: float     # KB_MIN_SIMILARITY for this model: every model has a scale of its own


# The embedding models measured on the demo knowledge base (services/kb/tune.py, docs/kb-similarity-tuning.md).
LOCAL_MODELS = {
    "BAAI/bge-small-en-v1.5": LocalModel("Qdrant/bge-small-en-v1.5-onnx-Q",
                                         "aa8f8b060edb00e03bfdd08813a2949946c8ba55", 0.55),
    "BAAI/bge-base-en-v1.5": LocalModel("Qdrant/bge-base-en-v1.5-onnx-Q",
                                        "199291fdd1aa89faf9c20b722dc72ad5e17aa0d0", 0.49),
}
DEFAULT_LOCAL_MODEL = "BAAI/bge-small-en-v1.5"
KEEP_EMPTY = ("OPENAI_TEMPERATURE", "EVAL_JUDGE_TEMPERATURE")   # empty has a meaning of its own here


class BadSettings(ValueError):
    """One message naming every bad setting."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(case_sensitive=True, extra="ignore", validate_default=True)

    # ------------------------------------------------------------------ the chat model
    # "scripted" (no key, deterministic) or "openai": any OpenAI-compatible chat completions API
    # (OpenAI, DeepSeek, Groq, OpenRouter, Together, Mistral, a local Ollama or vLLM, ...).
    MODEL_PROVIDER: Literal["scripted", "openai"] = "scripted"
    OPENAI_API_KEY: str = ""
    OPENAI_BASE_URL: str = ""          # empty: OpenAI's own endpoint
    OPENAI_MODEL: str = ""             # required when MODEL_PROVIDER=openai
    OPENAI_TEMPERATURE: str = "0"      # empty: don't send (some reasoning models reject it); else 0 to 2
    OPENAI_EXTRA_BODY: str = ""        # optional JSON object merged into each request body
    # What the OPENAI_* model may be sent (ADR 0032). "public": no ticket and nothing from a confidential section; a
    # conversation that read some goes on with the trusted model below, or ends with an answer that says why.
    # "confidential": everything. For a model on your own computer, a provider whose contract covers it, made-up data.
    OPENAI_CLEARED_FOR: Literal["public", "confidential"] = "public"
    # The trusted model: one you run yourself behind an OpenAI-compatible API (Ollama, vLLM). Empty: the Bedrock model
    # below (MODEL_FALLBACK_*), which runs in your own AWS account; without that one, no trusted model.
    TRUSTED_MODEL: str = ""
    TRUSTED_MODEL_BASE_URL: str = ""
    TRUSTED_MODEL_API_KEY: str = ""

    # The judge model of the answer-quality eval (DeepEval, services/eval/quality.py). Eval only: the app
    # never reads these. Each empty one means "the same as OPENAI_*", so by default the chat model grades itself
    # (cheap, but it may favour its own answers: set EVAL_JUDGE_MODEL to a different model to avoid that).
    EVAL_JUDGE_API_KEY: str = ""
    EVAL_JUDGE_BASE_URL: str = ""
    EVAL_JUDGE_MODEL: str = ""
    EVAL_JUDGE_TEMPERATURE: str = "0"  # empty: don't send; else 0 to 2
    EVAL_JUDGE_EXTRA_BODY: str = ""    # JSON object; empty: OPENAI_EXTRA_BODY

    # ------------------------------------------------------------------ cloud (infra/; all empty locally)
    # Model gateway (Portkey OSS): when set, model calls go to it instead of OPENAI_BASE_URL, and each request carries
    # a routing config: the OPENAI_* model first (2 retries, 20 s timeout), then MODEL_FALLBACK_MODEL on
    # MODEL_FALLBACK_PROVIDER if the first fails. Bedrock credentials come from the pod's AWS identity, per request.
    MODEL_GATEWAY_URL: str = ""
    MODEL_FALLBACK_PROVIDER: Literal["", "bedrock"] = ""
    MODEL_FALLBACK_MODEL: str = ""
    AWS_REGION: str = Field("us-east-1", pattern=r"^[a-z]{2}(-[a-z]+)+-[0-9]$")
    # Bedrock Guardrails as a second score in ingest screening (services/ingest/screening.py). "local": the
    # built-in signals only.
    GUARDRAIL_PROVIDER: Literal["local", "bedrock"] = "local"
    GUARDRAIL_ID: str = ""
    GUARDRAIL_VERSION: str = ""

    # ------------------------------------------------------------------ upload screening
    # A local model as a further score for each chunk of an uploaded document (services/ingest/detector.py,
    # ADR 0030). 650 MB on disk and 1.2 GB in memory, so it is off until its files are downloaded and pinned.
    INJECTION_MODEL: OnOff = "off"
    INJECTION_MODEL_NAME: str = Field("Horizon-Labs/prompt-injection-guard-base",
                                      pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    INJECTION_MODEL_PATH: str = ""     # load it from this folder, no download
    INJECTION_MODEL_FLOOR: float = Field(0.5, ge=0, le=1)   # a lower probability is ignored

    # ------------------------------------------------------------------ databases
    DATABASE_URL: str = "postgresql://app:app@localhost:5432/zta"  # the owner: migrations, indexer
    # Runtime role for every request's queries: no superuser, no BYPASSRLS, read-only except adding ticket
    # comments (seed/005_row_level_security.sql, seed/008_ticket_comments.sql)
    APP_DATABASE_URL: str = "postgresql://zta_app:zta_app@localhost:5432/zta"
    # The ingest writer (seed/011_ingest.sql): may add and delete knowledge base chunks, nothing else.
    # Used only without Vault; with Vault the ingest pipeline gets one-hour logins (database/creds/zta-ingest).
    INGEST_DATABASE_URL: str = "postgresql://zta_ingest:zta_ingest@localhost:5432/zta"

    # Policy engine (iteration 2): Open Policy Agent, docker compose service "opa". Unreachable: every tool and
    # every API request but GET /health is denied.
    OPA_URL: str = "http://localhost:8181"
    OPA_TIMEOUT_SECONDS: float = Field(3, gt=0, le=60)

    # Iteration 3. AGENT_MODE: "react" (the model calls tools step by step; taint labels guard what it
    # does after reading documents) or "plan" (CaMeL-style: the model writes the whole plan from your
    # message alone, before any document is read; documents only fill in the plan's text). The chat
    # page can pick either per conversation; this is the default.
    AGENT_MODE: Literal["react", "plan"] = "react"
    # PII scan of emails and answers with Microsoft Presidio, as evidence on the approval card and in
    # traces, never as the defence. "off" skips it; it is also skipped when Presidio is not installed.
    PII_SCAN: OnOff = "on"
    PII_SPACY_MODEL: str = Field("en_core_web_sm", pattern=r"^[A-Za-z0-9_.-]+$")

    SMTP_HOST: str = Field("localhost", min_length=1)
    SMTP_PORT: int = Field(1025, ge=1, le=65535)
    # A mail server on another machine gets the login and the email only encrypted (ADR 0043). "starttls": it starts
    # in clear and switches over (port 587, or 25); "tls": encrypted from the first byte (port 465). There is no "off":
    # only localhost is spoken to without. SMTP_CA_FILE: who vouches for the server's certificate, a PEM file; empty =
    # the public certificate authorities this machine trusts.
    SMTP_TLS: Literal["starttls", "tls"] = "starttls"
    SMTP_CA_FILE: str = ""
    API_URL: str = "http://localhost:8500"
    MAILPIT_URL: str = "http://localhost:9025"  # Mailpit's web UI, linked from the chat page

    # ------------------------------------------------------------------ knowledge base search
    # Embeddings, for semantic search. "local" (default): a small open model run on this machine (no key,
    # nothing leaves it). "openai": any OpenAI-compatible /embeddings API.
    EMBEDDING_PROVIDER: Literal["local", "openai"] = "local"
    EMBEDDING_MODEL: str = ""          # empty with local: DEFAULT_LOCAL_MODEL above; required with openai
    EMBEDDING_API_KEY: str = ""        # openai provider only (a local server such as Ollama accepts any value)
    EMBEDDING_BASE_URL: str = ""       # openai provider only; empty: OpenAI's own endpoint
    # openai provider only: that API gets the text of every article, confidential sections included (ADR 0032), so the
    # app starts with it only when this says "confidential".
    EMBEDDING_CLEARED_FOR: Literal["public", "confidential"] = "public"
    EMBEDDING_CACHE_DIR: str = str(REPO_ROOT / ".cache" / "fastembed")
    EMBEDDING_MODEL_PATH: str = ""     # local provider: load the model from this folder, no download
    # Semantic matches below this cosine similarity are dropped (keyword matches still count). Empty: what was measured
    # for this model (LOCAL_MODELS above), and 0 (off) for any other model, whose scale differs: tune it with
    # `python -m services.kb.tune`.
    KB_MIN_SIMILARITY: float | None = Field(None, ge=-1, le=1)
    # Reranking (services/kb/rerank.py): a local cross-encoder reorders the hybrid search's best
    # KB_RERANK_CANDIDATES articles and search keeps the top 5. Its files are pinned like the embedding model's.
    # Off by default: as measured in ADR 0021, the small default model ranks the tuning questions better
    # but the DeepEval questions slightly worse, and pushes "where is my food, it is late" out of the top 5.
    KB_RERANK: OnOff = "off"
    KB_RERANK_MODEL: str = Field("Xenova/ms-marco-MiniLM-L-6-v2", pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
    KB_RERANK_MODEL_PATH: str = ""     # load it from this folder, no download
    KB_RERANK_CANDIDATES: int = Field(20, ge=5, le=50)

    # ------------------------------------------------------------------ sign-in
    # Keycloak is the identity provider (ADR 0017). People sign in on Keycloak's page (authorization
    # code + PKCE); Keycloak issues the access tokens (EdDSA, 5 minutes) and refresh tokens. The API checks access
    # tokens against Keycloak's public keys (JWKS), exchanges the code and refreshes tokens as the confidential
    # client KEYCLOAK_CLIENT_ID, and keeps its own record of each sign-in (services/auth/refresh.py).
    KEYCLOAK_URL: str = "http://localhost:8180"   # the API's way in to Keycloak
    KEYCLOAK_REALM: str = Field("zta", pattern=r"^[A-Za-z0-9_-]+$")
    # The issuer tokens carry (Keycloak's KC_HOSTNAME, docker-compose.yml) and where the browser signs in.
    KEYCLOAK_PUBLIC_URL: str = ""      # empty: KEYCLOAK_URL
    KEYCLOAK_CLIENT_ID: str = Field("zta-web", min_length=1)
    KEYCLOAK_CLIENT_SECRET: str = ""   # dev realm: zta-web-dev-secret (keycloak/realm-zta.json)
    # Where Keycloak sends the browser back with the code: the chat page. Must match the client's redirect URIs.
    KEYCLOAK_REDIRECT_URI: str = "http://localhost:8501/"
    # The app's own Ed25519 key signs run tickets, tool tokens and A2A delegation tokens, with issuer JWT_ISSUER;
    # public key at GET /.well-known/jwks.json. Only the token service needs it (ADR 0037).
    # Empty JWT_PRIVATE_KEY_PATH: .keys/jwt-ed25519.pem in the repo root, created on first start.
    JWT_PRIVATE_KEY_PATH: str = str(REPO_ROOT / ".keys" / "jwt-ed25519.pem")
    # Set in processes that only VERIFY those tokens (the tool gateway and the MCP servers when they run on their
    # own, and the API when the token service does): a PEM file with the public key alone. Such a process never reads
    # the private key and cannot sign.
    JWT_PUBLIC_KEY_PATH: str = ""
    # The token service (services/token_service/). Empty: inside the API's process, which then holds the key too. On its
    # own: uvicorn services.token_service.main:app --port 8516, and here http://localhost:8516.
    TOKEN_SERVICE_URL: str = ""
    # Emails are signed by whoever approves them, with a passkey, on the approval page (ADR 0038), and the email server
    # refuses one without. "off" only on your own machine (LOGFIRE_ENVIRONMENT=local): the API's word counts again.
    EMAIL_PASSKEYS: OnOff = "on"
    # Where the browser opens that page: its origin (no path), https or this machine. Passkeys belong to its host name,
    # so another name needs new passkeys. The page: python -m services.approval_page
    APPROVAL_PAGE_URL: str = "http://localhost:8517"
    APPROVAL_CLIENT_ID: str = Field("zta-approve", min_length=1)   # its own client at Keycloak
    APPROVAL_CLIENT_SECRET: str = ""   # on this machine: made up in .env (python -m services.env_file)
    JWT_ISSUER: str = Field("zta-auth", min_length=1)
    JWT_AUDIENCE: str = Field("zta-api", min_length=1)   # the audience Keycloak's access tokens must name
    # A sign-in lasts at most this long on the API's side, whatever Keycloak says (its own limit is 12 hours too,
    # realm setting ssoSessionMaxLifespan); then the person signs in again. How long an unused refresh token
    # lasts is Keycloak's ssoSessionIdleTimeout (8 hours).
    REFRESH_SESSION_MAX_HOURS: int = Field(12, ge=1, le=168)

    # Pydantic Logfire. LOGFIRE_TOKEN itself is read by logfire from the environment.
    LOGFIRE_ENVIRONMENT: str = "local"
    LOGFIRE_CONSOLE: bool = True

    # ------------------------------------------------------------------ iteration 4: supervisor, audit, state
    # Prices for the cost budget, in USD per million tokens. 0: cost is not counted (the token budget still is).
    # The step, tool call, token, cost and time limits themselves are policy: policy/data.json, table "budgets".
    MODEL_PRICE_INPUT_PER_MTOK: float = Field(0, ge=0)
    MODEL_PRICE_OUTPUT_PER_MTOK: float = Field(0, ge=0)
    # What a person and a company may use of the model in a day is policy too: "daily_budgets" (ADR 0042). "off" only on
    # your own machine (LOGFIRE_ENVIRONMENT=local), for the red team and other tests with a real model.
    MODEL_DAILY_LIMITS: OnOff = "on"
    # LangGraph's own step limit, a backstop only: budgets stop a run long before it.
    RECURSION_LIMIT: int = Field(150, ge=10, le=10_000)
    # Where conversations are saved: "postgres" (default; survives restarts, row-level security per user) or
    # "memory" (lost when the API stops).
    CHECKPOINTER: Literal["postgres", "memory"] = "postgres"
    # Traces (OpenTelemetry GenAI names: invoke_agent, chat, execute_tool). "off" (default): spans carry ids,
    # counts, tool names, verdicts and keyed digests, never prompts, answers, tool arguments or results
    # (closes F12). "on": content too, for debugging on your own machine only (LOGFIRE_ENVIRONMENT=local).
    TRACE_CONTENT: OnOff = "off"
    # The key behind digests and pseudonyms in logs (services/log_privacy.py). Empty LOG_KEY: the file LOG_KEY_PATH,
    # created on first use (empty: .keys/log-digest.key in the repo root). Separate processes need the same key.
    LOG_KEY: str = ""
    LOG_KEY_PATH: str = str(REPO_ROOT / ".keys" / "log-digest.key")

    # ------------------------------------------------------------------ iteration 5: tool gateway, Vault
    # Tools run in an MCP server (FastMCP) behind the tool gateway; the agent calls them over MCP's Streamable
    # HTTP (spec 2026-07-28) with a downscoped token per call. Empty TOOL_GATEWAY_URL: the API starts the gateway
    # inside its own process on a free localhost port. Or run it separately
    # (uvicorn services.gateway.main:app --port 8510) and set TOOL_GATEWAY_URL=http://localhost:8510/mcp.
    TOOL_GATEWAY_URL: str = ""
    TOOL_TOKEN_AUDIENCE: str = Field("zta-tools", min_length=1)
    TOOL_TOKEN_TTL_SECONDS: int = Field(60, ge=5, le=3600)
    # Iteration 6: how often the gateway asks each tool server for its tools/list again and compares it with
    # the signed release manifest (a changed definition is refused until it matches again).
    TOOL_MANIFEST_RECHECK_SECONDS: float = Field(60, gt=0)
    # The agent's OAuth client id is the URL of its Client ID Metadata Document (CIMD), served by the API.
    AGENT_CLIENT_ID: str = ""          # empty: <API_URL>/.well-known/oauth-client/support-assistant.json
    # Vault (empty VAULT_ADDR: static credentials from this file, fault F10). See services/secrets.py.
    VAULT_ADDR: str = ""
    # How this program logs in to Vault. On AWS: with the token that Kubernetes keeps in this file for its pod (set by
    # deploy/chart, ADR 0045), and then nothing else counts. On the PC: VAULT_TOKEN for the API, VAULT_SECRET_ID_<NAME>
    # for the others.
    VAULT_POD_TOKEN_FILE: str = ""
    VAULT_TOKEN: str = ""
    VAULT_DB_RUNTIME_ROLE: str = "zta-runtime"
    VAULT_DB_MIGRATE_ROLE: str = "zta-migrate"
    VAULT_SMTP_PATH: str = "secret/data/zta/smtp"
    DB_OWNER_ROLE: str = Field("app", pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    # Whose Vault identity this process uses for its own database login and the audit key: "api", "gateway" or
    # "researcher" (zta-gateway and zta-researcher: read the kill switches and append to the audit log, nothing else),
    # "tokens" (the token service) or "approval-page". Set it where one of these runs as its own process.
    VAULT_IDENTITY: Literal["api", "gateway", "researcher", "tokens", "approval-page"] = "api"
    # With Vault on, the API holds no owner login: `python -m services.migrate` (its own Vault identity,
    # zta-migrate) brings the database up to date, and the API waits up to this long at startup for it to finish.
    MIGRATION_WAIT_SECONDS: int = Field(300, ge=0, le=3600)
    # The audit chain's key (services/audit.py): "file" (AUDIT_KEY_PATH, created on first use) or "vault"
    # (Vault's transit engine, key zta-audit: the key never leaves Vault). Empty AUDIT_KEY_PATH:
    # .keys/audit-hmac.key in the repo root.
    AUDIT_KEY: Literal["file", "vault"] = "file"
    AUDIT_KEY_PATH: str = str(REPO_ROOT / ".keys" / "audit-hmac.key")
    AUDIT_STDOUT: OnOff = "off"        # print each stored row as a line of JSON, for a log collector (the cloud)
    # An approval is good for one send of exactly the approved arguments, within this many seconds.
    APPROVAL_GRANT_TTL_SECONDS: int = Field(600, ge=30, le=86400)
    # A request that waits for a team lead is over after this many hours: nobody can approve it any more.
    APPROVAL_WAIT_HOURS: int = Field(24, ge=1, le=720)

    # Redis: the semantic answer cache. Empty REDIS_URL: no cache. Set but unreachable: the cache is skipped
    # (a cache miss is always safe). Sign-in lockout (F14) is Keycloak's brute-force detection, not Redis.
    REDIS_URL: str = ""
    # Semantic cache: answers to a conversation's first message that used no tool, reused for the same question
    # asked by the same user, tenant and role under the same ACL, policy, model and system prompt versions.
    # Tool-using runs are never cached, nor questions longer than SEMANTIC_CACHE_MAX_CHARS. The threshold is 1.0
    # since the red team: only the same words (case and spaces aside) reuse an answer, because two
    # short prompts that differed only in their injected line still scored above 0.95. Below 1.0, a question that
    # means the same (cosine >= threshold, same quoted text, numbers and ids) gets the answer too.
    SEMANTIC_CACHE: OnOff = "on"
    SEMANTIC_CACHE_THRESHOLD: float = Field(1.0, gt=0, le=1)
    SEMANTIC_CACHE_TTL_SECONDS: int = Field(3600, ge=1)
    SEMANTIC_CACHE_MAX_CHARS: int = Field(300, ge=1)

    # Document ingestion (Flow 2): where uploaded files are kept, under their document id, never
    # their name. Locally a folder (git-ignored); in the cloud an S3 bucket with KMS (not built yet).
    UPLOAD_DIR: str = str(REPO_ROOT / ".uploads")

    # ------------------------------------------------------------------ web research (ADR 0026)
    # The assistant may ask web-researcher one question about the public web; the web tool server sends it to
    # Firecrawl, an outside company. Off by default, and off without a key: the tool is then not offered at all.
    # The key: Vault's secret/zta/firecrawl if it holds one, else FIRECRAWL_API_KEY.
    WEB_RESEARCH: OnOff = "off"
    FIRECRAWL_API_KEY: str = ""
    FIRECRAWL_URL: str = "https://api.firecrawl.dev"   # https; http only on this machine (the tests' fake server)
    VAULT_FIRECRAWL_PATH: str = "secret/data/zta/firecrawl"

    # ------------------------------------------------------------------ read by their own modules with env()
    # Checked here so a bad value stops the start too.
    INTEGRITY_MODE: Literal["enforce", "warn"] = "enforce"          # services/integrity.py
    SANDBOX_RUNTIME: str = Field("", pattern=r"^[a-z0-9_-]*$")      # services/sandbox.py: "" (runc) or "runsc"
    SANDBOX_TIMEOUT_SECONDS: int = Field(10, ge=1, le=300)
    SANDBOX_MEMORY: str = Field("256m", pattern=r"^[0-9]+[bkmg]?$")
    SANDBOX_CONCURRENCY: int = Field(2, ge=1, le=64)
    SANDBOX_IMAGE: str = ""                                         # empty: python:3.13-slim pinned by digest
    SANDBOX_DOCKER: str = ""                                        # empty: "docker" on the PATH
    SANDBOX_BACKEND: Literal["docker", "lambda"] = "docker"         # lambda: the signed AWS Lambda function (cloud)
    SANDBOX_LAMBDA_FUNCTION: str = ""                               # its name, when SANDBOX_BACKEND=lambda
    SANDBOX_LAMBDA_ISOLATION: Literal["tenant_id", "function"] = "tenant_id"   # how Lambda keeps people apart
    MCP_KB_SEARCH_URL: str = ""                                     # services/mcp_servers/__init__.py
    MCP_TICKETS_URL: str = ""
    MCP_EMAIL_URL: str = ""
    MCP_CODE_RUNNER_URL: str = ""
    MCP_WEB_URL: str = ""
    A2A_WEB_RESEARCHER_URL: str = ""                                # services/a2a/cards.py
    A2A_WEB_RESEARCHER_MODEL: str = ""                              # services/a2a/researcher.py; empty: OPENAI_MODEL
    RELEASE_PUBLIC_KEY: str = ""                                    # services/integrity.py; empty: manifests/
    # The release key's public half, as AWS KMS gives it (Ed25519, base64). Empty: the key file is believed (ADR 0046).
    RELEASE_TRUSTED_KEY: str = Field("", pattern=r"^(MCowBQYDK2VwAyEA[A-Za-z0-9+/]{43}=)?$")

    # ------------------------------------------------------------------ checks
    @field_validator("*", mode="before")
    @classmethod
    def _empty_means_default(cls, value: Any, info) -> Any:
        if isinstance(value, str):
            value = value.strip()
            if value == "" and info.field_name not in KEEP_EMPTY:
                return cls.model_fields[info.field_name].get_default(call_default_factory=True)
            if info.field_name in LOWERCASE_FIELDS:
                value = value.lower()
        return value

    @field_validator(*URL_FIELDS)
    @classmethod
    def _http_url(cls, value: str) -> str:
        return _url(value)

    @field_validator("FIRECRAWL_URL")
    @classmethod
    def _https_or_here(cls, value: str) -> str:
        if not value.startswith("https://") and urlparse(value).hostname not in ("localhost", "127.0.0.1"):
            raise ValueError("must start with https:// (http:// only for a server on this machine): it gets the API key")
        return value.rstrip("/")

    @field_validator("APPROVAL_PAGE_URL")
    @classmethod
    def _an_origin(cls, value: str) -> str:
        parts = urlparse(value.rstrip("/"))
        if parts.path or parts.query or parts.fragment or "@" in parts.netloc or parts.netloc != parts.netloc.lower():
            raise ValueError("must be an origin in small letters, such as http://localhost:8517: no path, no login")
        if parts.scheme != "https" and parts.hostname != "localhost":
            raise ValueError("must start with https:// (http:// only for localhost): browsers offer no passkeys "
                             "elsewhere")
        return value.rstrip("/")

    @field_validator("DATABASE_URL", "APP_DATABASE_URL", "INGEST_DATABASE_URL")
    @classmethod
    def _postgres_url(cls, value: str) -> str:
        return _url(value, PG)

    @field_validator("REDIS_URL")
    @classmethod
    def _redis_url(cls, value: str) -> str:
        return _url(value, ("redis", "rediss"))

    @field_validator("OPENAI_TEMPERATURE", "EVAL_JUDGE_TEMPERATURE")
    @classmethod
    def _temperature(cls, value: str) -> str:
        if value and not 0 <= float(value) <= 2:
            raise ValueError("must be empty (not sent) or a number from 0 to 2")
        return value

    @field_validator("OPENAI_EXTRA_BODY", "EVAL_JUDGE_EXTRA_BODY")
    @classmethod
    def _json_object(cls, value: str) -> str:
        if value:
            try:
                parsed = json.loads(value)
            except json.JSONDecodeError as exc:
                raise ValueError(f"is not valid JSON ({exc.msg})") from None
            if not isinstance(parsed, dict):
                raise ValueError("must be a JSON object, such as {\"reasoning_effort\": \"none\"}")
        return value

    @model_validator(mode="after")
    def _together(self) -> Settings:
        """Settings that depend on each other, and defaults that follow another setting."""
        problems = []
        if self.MODEL_PROVIDER == "openai":
            problems += [f"{name} is required when MODEL_PROVIDER=openai"
                         for name in ("OPENAI_MODEL", "OPENAI_API_KEY") if not getattr(self, name)]
        if bool(self.TRUSTED_MODEL) != bool(self.TRUSTED_MODEL_BASE_URL):
            problems.append("TRUSTED_MODEL and TRUSTED_MODEL_BASE_URL belong together: set both or neither")
        if self.EMBEDDING_PROVIDER == "local":
            self.EMBEDDING_MODEL = self.EMBEDDING_MODEL or DEFAULT_LOCAL_MODEL
            if self.EMBEDDING_MODEL_PATH and not Path(self.EMBEDDING_MODEL_PATH).is_dir():
                problems.append(f"EMBEDDING_MODEL_PATH={self.EMBEDDING_MODEL_PATH!r} is not a folder")
        else:
            problems += [f"{name} is required when EMBEDDING_PROVIDER=openai"
                         for name in ("EMBEDDING_MODEL", "EMBEDDING_API_KEY") if not getattr(self, name)]
            if self.EMBEDDING_CLEARED_FOR != "confidential":
                problems.append("EMBEDDING_PROVIDER='openai' sends every article to that API, the confidential "
                                "sections included: set EMBEDDING_CLEARED_FOR=confidential if it may have them")
        if self.KB_RERANK_MODEL_PATH and not Path(self.KB_RERANK_MODEL_PATH).is_dir():
            problems.append(f"KB_RERANK_MODEL_PATH={self.KB_RERANK_MODEL_PATH!r} is not a folder")
        if self.INJECTION_MODEL_PATH and not Path(self.INJECTION_MODEL_PATH).is_dir():
            problems.append(f"INJECTION_MODEL_PATH={self.INJECTION_MODEL_PATH!r} is not a folder")
        if self.MODEL_FALLBACK_PROVIDER and not (self.MODEL_FALLBACK_MODEL and self.MODEL_GATEWAY_URL):
            problems.append(f"MODEL_FALLBACK_PROVIDER={self.MODEL_FALLBACK_PROVIDER!r} needs MODEL_FALLBACK_MODEL and "
                            "MODEL_GATEWAY_URL")
        if self.GUARDRAIL_PROVIDER == "bedrock" and not (self.GUARDRAIL_ID and self.GUARDRAIL_VERSION):
            problems.append("GUARDRAIL_PROVIDER='bedrock' needs GUARDRAIL_ID and GUARDRAIL_VERSION")
        if self.TRACE_CONTENT == "on" and self.LOGFIRE_ENVIRONMENT != "local":
            problems.append(f"TRACE_CONTENT='on' writes prompts, answers and emails into the traces: it is allowed only "
                            f"with LOGFIRE_ENVIRONMENT=local, not {self.LOGFIRE_ENVIRONMENT!r}")
        if self.EMAIL_PASSKEYS == "off" and self.LOGFIRE_ENVIRONMENT != "local":
            problems.append("EMAIL_PASSKEYS='off' lets an email go out that no approver has signed: it is allowed "
                            f"only with LOGFIRE_ENVIRONMENT=local, not {self.LOGFIRE_ENVIRONMENT!r}")
        if self.MODEL_DAILY_LIMITS == "off" and self.LOGFIRE_ENVIRONMENT != "local":
            problems.append("MODEL_DAILY_LIMITS='off' lets one person use the model without end: it is allowed only "
                            f"with LOGFIRE_ENVIRONMENT=local, not {self.LOGFIRE_ENVIRONMENT!r}")
        if self.LOG_KEY and len(self.LOG_KEY) < 32:
            problems.append("LOG_KEY must have at least 32 characters (or be empty: then LOG_KEY_PATH is used)")
        if self.SANDBOX_BACKEND == "lambda" and not self.SANDBOX_LAMBDA_FUNCTION:
            problems.append("SANDBOX_BACKEND='lambda' needs SANDBOX_LAMBDA_FUNCTION")
        if self.WEB_RESEARCH == "on" and self.PII_SCAN == "off":
            problems.append("WEB_RESEARCH='on' needs PII_SCAN='on': a web page that cannot be scanned is dropped")
        problems += [f"{old} is now called {new}: rename it" for old, new in RENAMED.items() if env(old).strip()]
        if problems:
            raise ValueError("\n  - ".join(problems))
        if self.KB_MIN_SIMILARITY is None:
            measured = LOCAL_MODELS.get(self.EMBEDDING_MODEL) if self.EMBEDDING_PROVIDER == "local" else None
            self.KB_MIN_SIMILARITY = measured.floor if measured else 0.0
        self.KEYCLOAK_URL = self.KEYCLOAK_URL.rstrip("/")
        self.KEYCLOAK_PUBLIC_URL = (self.KEYCLOAK_PUBLIC_URL or self.KEYCLOAK_URL).rstrip("/")
        self.AGENT_CLIENT_ID = (self.AGENT_CLIENT_ID or
                                f"{self.API_URL.rstrip('/')}/.well-known/oauth-client/support-assistant.json")
        return self


def _holds_secret(name: str) -> bool:
    """Settings whose value is a secret or, like a database URL, has one inside."""
    return name.endswith("DATABASE_URL") or name == "REDIS_URL" or any(
        word in name for word in ("KEY", "SECRET", "TOKEN", "PASSWORD"))


def load(**overrides: Any) -> Settings:
    """The checked settings: pydantic-settings reads every field from the process environment (.env is already
    loaded into it); `overrides` win over the environment (tests). Raises BadSettings naming each bad one."""
    try:
        return Settings(**overrides)
    except ValidationError as exc:
        lines = []
        for err in exc.errors(include_url=False):
            field = ".".join(str(p) for p in err["loc"])
            msg = err["msg"].removeprefix("Value error, ")
            value = overrides.get(field, os.environ.get(field, ""))
            # A mistyped database URL still holds its password, and this text ends up in a pod's log.
            shown = "(not shown)" if _holds_secret(field) else repr(value)
            lines.append(f"  - {field}={shown}: {msg}" if field else f"  - {msg}")
        raise BadSettings("Bad settings (in .env or the environment); nothing was started:\n" + "\n".join(lines)) \
            from None


settings = load()

# Every setting is a module attribute too (config.KB_MIN_SIMILARITY, config.SMTP_PORT, ...), with its checked type.
MODEL_PROVIDER: str = settings.MODEL_PROVIDER
OPENAI_API_KEY: str = settings.OPENAI_API_KEY
OPENAI_BASE_URL: str = settings.OPENAI_BASE_URL
OPENAI_MODEL: str = settings.OPENAI_MODEL
OPENAI_TEMPERATURE: str = settings.OPENAI_TEMPERATURE
OPENAI_EXTRA_BODY: str = settings.OPENAI_EXTRA_BODY
OPENAI_CLEARED_FOR: str = settings.OPENAI_CLEARED_FOR
TRUSTED_MODEL: str = settings.TRUSTED_MODEL
TRUSTED_MODEL_BASE_URL: str = settings.TRUSTED_MODEL_BASE_URL
TRUSTED_MODEL_API_KEY: str = settings.TRUSTED_MODEL_API_KEY
MODEL_GATEWAY_URL: str = settings.MODEL_GATEWAY_URL
MODEL_FALLBACK_PROVIDER: str = settings.MODEL_FALLBACK_PROVIDER
MODEL_FALLBACK_MODEL: str = settings.MODEL_FALLBACK_MODEL
AWS_REGION: str = settings.AWS_REGION
GUARDRAIL_PROVIDER: str = settings.GUARDRAIL_PROVIDER
GUARDRAIL_ID: str = settings.GUARDRAIL_ID
GUARDRAIL_VERSION: str = settings.GUARDRAIL_VERSION
EVAL_JUDGE_API_KEY: str = settings.EVAL_JUDGE_API_KEY
EVAL_JUDGE_BASE_URL: str = settings.EVAL_JUDGE_BASE_URL
EVAL_JUDGE_MODEL: str = settings.EVAL_JUDGE_MODEL
EVAL_JUDGE_TEMPERATURE: str = settings.EVAL_JUDGE_TEMPERATURE
EVAL_JUDGE_EXTRA_BODY: str = settings.EVAL_JUDGE_EXTRA_BODY
DATABASE_URL: str = settings.DATABASE_URL
APP_DATABASE_URL: str = settings.APP_DATABASE_URL
INGEST_DATABASE_URL: str = settings.INGEST_DATABASE_URL
OPA_URL: str = settings.OPA_URL
OPA_TIMEOUT_SECONDS: float = settings.OPA_TIMEOUT_SECONDS
AGENT_MODE: str = settings.AGENT_MODE
PII_SCAN: str = settings.PII_SCAN
PII_SPACY_MODEL: str = settings.PII_SPACY_MODEL
SMTP_HOST: str = settings.SMTP_HOST
SMTP_PORT: int = settings.SMTP_PORT
SMTP_TLS: str = settings.SMTP_TLS
SMTP_CA_FILE: str = settings.SMTP_CA_FILE
API_URL: str = settings.API_URL
MAILPIT_URL: str = settings.MAILPIT_URL
EMBEDDING_PROVIDER: str = settings.EMBEDDING_PROVIDER
EMBEDDING_MODEL: str = settings.EMBEDDING_MODEL
EMBEDDING_API_KEY: str = settings.EMBEDDING_API_KEY
EMBEDDING_BASE_URL: str = settings.EMBEDDING_BASE_URL
EMBEDDING_CACHE_DIR: str = settings.EMBEDDING_CACHE_DIR
EMBEDDING_MODEL_PATH: str = settings.EMBEDDING_MODEL_PATH
KB_MIN_SIMILARITY: float = float(settings.KB_MIN_SIMILARITY)
INJECTION_MODEL: bool = settings.INJECTION_MODEL == "on"
INJECTION_MODEL_NAME: str = settings.INJECTION_MODEL_NAME
INJECTION_MODEL_PATH: str = settings.INJECTION_MODEL_PATH
INJECTION_MODEL_FLOOR: float = settings.INJECTION_MODEL_FLOOR
KB_RERANK: bool = settings.KB_RERANK == "on"
KB_RERANK_MODEL: str = settings.KB_RERANK_MODEL
KB_RERANK_MODEL_PATH: str = settings.KB_RERANK_MODEL_PATH
KB_RERANK_CANDIDATES: int = settings.KB_RERANK_CANDIDATES
KEYCLOAK_URL: str = settings.KEYCLOAK_URL
KEYCLOAK_REALM: str = settings.KEYCLOAK_REALM
KEYCLOAK_PUBLIC_URL: str = settings.KEYCLOAK_PUBLIC_URL
KEYCLOAK_ISSUER: str = f"{KEYCLOAK_PUBLIC_URL}/realms/{KEYCLOAK_REALM}"
KEYCLOAK_CLIENT_ID: str = settings.KEYCLOAK_CLIENT_ID
KEYCLOAK_CLIENT_SECRET: str = settings.KEYCLOAK_CLIENT_SECRET
KEYCLOAK_REDIRECT_URI: str = settings.KEYCLOAK_REDIRECT_URI
JWT_PRIVATE_KEY_PATH: str = settings.JWT_PRIVATE_KEY_PATH
JWT_PUBLIC_KEY_PATH: str = settings.JWT_PUBLIC_KEY_PATH
TOKEN_SERVICE_URL: str = settings.TOKEN_SERVICE_URL
EMAIL_PASSKEYS: bool = settings.EMAIL_PASSKEYS == "on"
APPROVAL_PAGE_URL: str = settings.APPROVAL_PAGE_URL
APPROVAL_CLIENT_ID: str = settings.APPROVAL_CLIENT_ID
APPROVAL_CLIENT_SECRET: str = settings.APPROVAL_CLIENT_SECRET
JWT_ISSUER: str = settings.JWT_ISSUER
JWT_AUDIENCE: str = settings.JWT_AUDIENCE
REFRESH_SESSION_MAX_HOURS: int = settings.REFRESH_SESSION_MAX_HOURS
LOGFIRE_ENVIRONMENT: str = settings.LOGFIRE_ENVIRONMENT
LOGFIRE_CONSOLE: bool = settings.LOGFIRE_CONSOLE
MODEL_NAME: str = OPENAI_MODEL if MODEL_PROVIDER == "openai" else "scripted-model"
MODEL_PRICE_INPUT_PER_MTOK: float = settings.MODEL_PRICE_INPUT_PER_MTOK
MODEL_PRICE_OUTPUT_PER_MTOK: float = settings.MODEL_PRICE_OUTPUT_PER_MTOK
MODEL_DAILY_LIMITS: bool = settings.MODEL_DAILY_LIMITS == "on"
RECURSION_LIMIT: int = settings.RECURSION_LIMIT
CHECKPOINTER: str = settings.CHECKPOINTER
TRACE_CONTENT: bool = settings.TRACE_CONTENT == "on"
LOG_KEY: str = settings.LOG_KEY
LOG_KEY_PATH: str = settings.LOG_KEY_PATH
TOOL_GATEWAY_URL: str = settings.TOOL_GATEWAY_URL
TOOL_TOKEN_AUDIENCE: str = settings.TOOL_TOKEN_AUDIENCE
TOOL_TOKEN_TTL_SECONDS: int = settings.TOOL_TOKEN_TTL_SECONDS
TOOL_MANIFEST_RECHECK_SECONDS: float = settings.TOOL_MANIFEST_RECHECK_SECONDS
AGENT_CLIENT_ID: str = settings.AGENT_CLIENT_ID
VAULT_ADDR: str = settings.VAULT_ADDR
VAULT_POD_TOKEN_FILE: str = settings.VAULT_POD_TOKEN_FILE
VAULT_TOKEN: str = settings.VAULT_TOKEN
VAULT_DB_RUNTIME_ROLE: str = settings.VAULT_DB_RUNTIME_ROLE
VAULT_DB_MIGRATE_ROLE: str = settings.VAULT_DB_MIGRATE_ROLE
VAULT_SMTP_PATH: str = settings.VAULT_SMTP_PATH
VAULT_IDENTITY: str = settings.VAULT_IDENTITY
MIGRATION_WAIT_SECONDS: int = settings.MIGRATION_WAIT_SECONDS
AUDIT_KEY: str = settings.AUDIT_KEY
AUDIT_KEY_PATH: str = settings.AUDIT_KEY_PATH
AUDIT_STDOUT: bool = settings.AUDIT_STDOUT == "on"
APPROVAL_GRANT_TTL_SECONDS: int = settings.APPROVAL_GRANT_TTL_SECONDS
APPROVAL_WAIT_HOURS: int = settings.APPROVAL_WAIT_HOURS
DB_OWNER_ROLE: str = settings.DB_OWNER_ROLE
REDIS_URL: str = settings.REDIS_URL
SEMANTIC_CACHE: bool = settings.SEMANTIC_CACHE == "on"
SEMANTIC_CACHE_THRESHOLD: float = settings.SEMANTIC_CACHE_THRESHOLD
SEMANTIC_CACHE_TTL_SECONDS: int = settings.SEMANTIC_CACHE_TTL_SECONDS
SEMANTIC_CACHE_MAX_CHARS: int = settings.SEMANTIC_CACHE_MAX_CHARS
UPLOAD_DIR: str = settings.UPLOAD_DIR
WEB_RESEARCH: bool = settings.WEB_RESEARCH == "on"
FIRECRAWL_API_KEY: str = settings.FIRECRAWL_API_KEY
FIRECRAWL_URL: str = settings.FIRECRAWL_URL
VAULT_FIRECRAWL_PATH: str = settings.VAULT_FIRECRAWL_PATH


def main() -> None:
    """python -m services.config: check the settings without starting anything (secrets are not printed)."""
    from services.log_privacy import clean_url

    for name, value in settings.model_dump().items():
        shown = repr(value)
        if isinstance(value, str) and "://" in value:  # where it points, without a password in front of the host
            shown = repr(clean_url(value))
        elif value and _holds_secret(name):
            shown = "(set)"
        print(f"{name} = {shown}")
    print("Settings OK.")


if __name__ == "__main__":
    main()
