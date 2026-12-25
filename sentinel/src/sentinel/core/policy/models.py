"""Operator-signed objects."""
from typing import Annotated, Literal

from pydantic import Field

from sentinel.schemas.tools import Environment, ExcludedPaths, Profile, Strict

SideEffect = Literal["passive_observation", "read_only_verification", "controlled_state_change"]
DataMode = Literal["local_only", "metadata_only", "source_assisted"]


class ScopeTarget(Strict):
    origin: str
    addresses: Annotated[list[str], Field(min_length=1)]
    address_class: Literal["public", "private", "loopback"]


class ScopeLimits(Strict):
    rps: Annotated[int, Field(ge=1, le=20)]
    concurrency: Annotated[int, Field(ge=1, le=4)]
    total_requests: Annotated[int, Field(ge=1, le=10_000)]
    timeout_s: Annotated[int, Field(ge=1, le=60)]


class Scope(Strict):
    schema_version: Literal["2.0"]
    assessment_id: str
    mode: Literal["repository_audit", "live", "combined"]
    repository_path: str | None
    targets: list[ScopeTarget]
    environment: Environment
    profile: Profile
    limits: ScopeLimits
    not_before: str
    not_after: str
    excluded_paths: ExcludedPaths
    allow_page_load_gets: bool
    data_mode: DataMode
    account_refs: list[str]


class Approval(Strict):
    approval_id: str
    installation_id: str
    assessment_id: str
    check_id: str
    check_hash: str
    target: str
    http_method: str
    path: str
    category: str
    account_refs: list[str]
    max_requests: Annotated[int, Field(ge=1, le=100)]
    side_effect: SideEffect
    scope_hash: str
    plan_hash: str
    issued_at: str
    expires_at: str
    approver: str
    previous_audit_hash: str
