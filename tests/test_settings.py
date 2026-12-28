"""pydantic-settings: a bad setting stops the start and is named.

Each case starts a fresh Python that imports services.config with one environment, the way the API, the UI and
every command start. Values set here win over .env (load_dotenv never overrides the environment)."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

from services import config

ROOT = Path(__file__).resolve().parents[1]


def _start(**env: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-c", "import services.config"], cwd=ROOT, capture_output=True,
                          text=True, timeout=60, env=os.environ | {"MODEL_PROVIDER": "scripted"} | env)


@pytest.mark.parametrize("name,value,words", [
    ("KB_MIN_SIMILARITY", "0,55", "valid number"),        # a comma: used to fail only mid-search
    ("KB_MIN_SIMILARITY", "1.5", "less than or equal to 1"),
    ("AGENT_MODE", "plna", "'react' or 'plan'"),           # used to run react without a word
    ("EMBEDDING_PROVIDER", "olama", "'local' or 'openai'"),
    ("SMTP_PORT", "1025x", "valid integer"),
    ("SMTP_PORT", "70000", "less than or equal to 65535"),
    ("OPA_URL", "localhost:8181", "http:// or https://"),
    ("DATABASE_URL", "mysql://app@localhost/zta", "postgresql://"),
    ("REDIS_URL", "localhost:6379", "redis://"),
    ("CHECKPOINTER", "sqlite", "'postgres' or 'memory'"),
    ("TRACE_CONTENT", "yes", "'on' or 'off'"),
    ("INTEGRITY_MODE", "off", "'enforce' or 'warn'"),
    ("OPENAI_EXTRA_BODY", "{reasoning_effort: none}", "not valid JSON"),
    ("OPENAI_TEMPERATURE", "7", "from 0 to 2"),
    ("SEMANTIC_CACHE_THRESHOLD", "95", "less than or equal to 1"),
    ("SANDBOX_MEMORY", "256 MB", "pattern"),
    ("EMBEDDING_MODEL_PATH", "/no/such/folder", "is not a folder"),
    ("GUARDRAIL_PROVIDER", "bedrock", "needs GUARDRAIL_ID"),             # cloud settings (infra/)
    ("SANDBOX_BACKEND", "lambda", "needs SANDBOX_LAMBDA_FUNCTION"),
    ("SANDBOX_BACKEND", "firecracker", "'docker' or 'lambda'"),
    ("SANDBOX_LAMBDA_ISOLATION", "none", "'tenant_id' or 'function'"),
    ("MODEL_FALLBACK_PROVIDER", "bedrock", "needs MODEL_FALLBACK_MODEL"),
    ("MODEL_GATEWAY_URL", "portkey:8787", "http:// or https://"),
    ("OPENAI_CLEARED_FOR", "internal", "'public' or 'confidential'"),
    ("TRUSTED_MODEL_BASE_URL", "localhost:11434/v1", "http:// or https://"),
    ("WEB_RESEARCH", "yes", "'on' or 'off'"),
    ("FIRECRAWL_URL", "http://api.firecrawl.dev", "must start with https://"),   # it gets the API key
])
def test_a_bad_setting_stops_the_start_and_is_named(name, value, words):
    r = _start(**{name: value})
    assert r.returncode != 0
    # An address that may hold a password is named but not printed: this text ends up in a pod's log.
    shown = "(not shown)" if name in ("DATABASE_URL", "REDIS_URL") else repr(value)
    assert "Bad settings" in r.stderr and f"{name}={shown}" in r.stderr and words in r.stderr, r.stderr[-600:]


def test_every_bad_setting_is_named_at_once():
    r = _start(AGENT_MODE="plna", SMTP_PORT="x", PII_SCAN="maybe")
    assert r.returncode != 0 and all(n in r.stderr for n in ("AGENT_MODE", "SMTP_PORT", "PII_SCAN"))


def test_settings_that_need_each_other():
    r = _start(MODEL_PROVIDER="openai", OPENAI_MODEL="", OPENAI_API_KEY="")
    assert r.returncode != 0 and "OPENAI_MODEL is required when MODEL_PROVIDER=openai" in r.stderr
    assert "OPENAI_API_KEY is required" in r.stderr
    r = _start(EMBEDDING_PROVIDER="openai", EMBEDDING_MODEL="", EMBEDDING_API_KEY="")
    assert r.returncode != 0 and "EMBEDDING_MODEL is required when EMBEDDING_PROVIDER=openai" in r.stderr


def test_a_trusted_model_needs_its_address():
    """Without one, "trusted" text would go to the default address: OpenAI's."""
    for half in ({"TRUSTED_MODEL": "qwen3"}, {"TRUSTED_MODEL_BASE_URL": "http://localhost:11434/v1"}):
        r = _start(**{"TRUSTED_MODEL": "", "TRUSTED_MODEL_BASE_URL": ""} | half)
        assert r.returncode != 0 and "TRUSTED_MODEL and TRUSTED_MODEL_BASE_URL belong together" in r.stderr
    assert _start(TRUSTED_MODEL="qwen3", TRUSTED_MODEL_BASE_URL="http://localhost:11434/v1").returncode == 0


def test_an_embeddings_api_must_be_cleared_for_every_article():
    api = {"EMBEDDING_PROVIDER": "openai", "EMBEDDING_MODEL": "m", "EMBEDDING_API_KEY": "k"}
    r = _start(**api)
    assert r.returncode != 0 and "set EMBEDDING_CLEARED_FOR=confidential" in r.stderr
    assert _start(**api, EMBEDDING_CLEARED_FOR="confidential").returncode == 0


def test_web_research_needs_the_personal_data_scan():
    r = _start(WEB_RESEARCH="on", PII_SCAN="off")
    assert r.returncode != 0 and "WEB_RESEARCH='on' needs PII_SCAN='on'" in r.stderr
    assert _start(WEB_RESEARCH="on", PII_SCAN="on").returncode == 0


def test_a_renamed_setting_is_named_not_ignored():
    r = _start(A2A_KB_RESEARCHER_URL="http://127.0.0.1:8520/a2a")
    assert r.returncode != 0 and "A2A_KB_RESEARCHER_URL is now called A2A_WEB_RESEARCHER_URL" in r.stderr
    # an old .env has the lines, empty: nothing is lost, so the app starts
    assert _start(A2A_KB_RESEARCHER_URL="", A2A_KB_RESEARCHER_MODEL="").returncode == 0


def test_empty_means_default_and_values_are_normalised():
    s = config.load(AGENT_MODE=" PLAN ", KB_MIN_SIMILARITY="", SMTP_PORT="", EMBEDDING_PROVIDER="local",
                    EMBEDDING_MODEL="", KEYCLOAK_PUBLIC_URL="", KEYCLOAK_URL="http://kc:8180/")
    assert s.AGENT_MODE == "plan" and s.SMTP_PORT == 1025 and s.EMBEDDING_MODEL == config.DEFAULT_LOCAL_MODEL
    assert config.LOCAL_MODELS[config.DEFAULT_LOCAL_MODEL].floor == s.KB_MIN_SIMILARITY
    assert s.KEYCLOAK_URL == s.KEYCLOAK_PUBLIC_URL == "http://kc:8180"
    # the one exception: an empty temperature means "do not send one" (some reasoning models reject it)
    assert config.load(OPENAI_TEMPERATURE="").OPENAI_TEMPERATURE == ""
    assert config.load(EMBEDDING_PROVIDER="openai", EMBEDDING_MODEL="m", EMBEDDING_API_KEY="k",
                       EMBEDDING_CLEARED_FOR="confidential", KB_MIN_SIMILARITY="").KB_MIN_SIMILARITY == 0.0


def test_module_attributes_keep_their_types():
    assert isinstance(config.SMTP_PORT, int) and isinstance(config.KB_MIN_SIMILARITY, float)
    assert isinstance(config.TRACE_CONTENT, bool) and isinstance(config.SEMANTIC_CACHE, bool)
    assert config.KEYCLOAK_ISSUER == f"{config.KEYCLOAK_PUBLIC_URL}/realms/{config.KEYCLOAK_REALM}"


def test_the_check_command_hides_secrets():
    r = subprocess.run([sys.executable, "-m", "services.config"], cwd=ROOT, capture_output=True, text=True,
                       timeout=60, env=os.environ | {"MODEL_PROVIDER": "scripted", "OPENAI_API_KEY": "sk-secret-1"})
    assert r.returncode == 0 and "Settings OK." in r.stdout and "sk-secret-1" not in r.stdout
