"""Small helpers shared by test files (fixtures live in conftest.py)."""
import uuid
from datetime import datetime, timedelta, timezone

from services.auth.models import SecurityContext

# seed/004_users.sql: one person per role in each tenant (admin: the platform admin), password "<username>-demo"
DEMO_USERS = {  # username: (tenant, role)
    "tom": ("foodcart", "manager"), "hana": ("foodcart", "hr"), "ben": ("foodcart", "tl"),
    "alice": ("foodcart", "developer"), "bob": ("foodcart", "customer"), "ada": ("foodcart", "admin"),
    "murray": ("quickcart", "manager"), "nina": ("quickcart", "hr"), "raj": ("quickcart", "tl"),
    "liam": ("quickcart", "developer"), "sofia": ("quickcart", "customer"), "omar": ("quickcart", "admin"),
}
USER_FOR = {(tenant, role): user for user, (tenant, role) in DEMO_USERS.items()}  # ("foodcart", "hr") -> "hana"
DEMO_PASSWORDS = {user: f"{user}-demo" for user in DEMO_USERS}


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def security_context(user="alice", tenant="foodcart", role="developer") -> SecurityContext:
    """What the API edge builds from a verified token."""
    return SecurityContext(user=user, tenant=tenant, role=role, display_name=user.title(), token_id=uuid.uuid4(),
                           expires_at=datetime.now(timezone.utc) + timedelta(minutes=30))
