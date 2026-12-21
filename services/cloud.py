"""AWS clients for the cloud deployment (infra/), created only when a cloud setting asks for them.

Credentials come from the pod's EKS Pod Identity (no keys in settings or files); boto3 finds and refreshes them
on its own. Nothing here is imported or used in a local run, where every cloud setting is empty.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any

from services import config


@lru_cache(maxsize=1)
def session() -> Any:
    import boto3   # imported lazily: local runs never need it

    return boto3.session.Session(region_name=config.AWS_REGION)


@lru_cache(maxsize=8)
def client(service: str) -> Any:
    from botocore.config import Config

    return session().client(service, config=Config(retries={"max_attempts": 3, "mode": "standard"},
                                                   connect_timeout=5, read_timeout=30))


def credentials() -> dict[str, str]:
    """The pod's current temporary AWS credentials (refreshed by boto3 before they expire)."""
    frozen = session().get_credentials().get_frozen_credentials()
    return {"aws_access_key_id": frozen.access_key, "aws_secret_access_key": frozen.secret_key,
            "aws_session_token": frozen.token or ""}
