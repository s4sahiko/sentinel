"""Strict input models for the 12 agent tools (TOOL_SCHEMAS.md, version 2.0).

Parse agent input with `model_validate_json` only: strict mode then accepts JSON types and nothing looser.
"""
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


def _unique(v: list) -> list:
    if len(set(v)) != len(v):
        raise ValueError("items must be unique")
    return v


def _url(v: str) -> str:
    parts = urlsplit(v)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("an http or https URL with a host is required")
    if parts.username is not None or "@" in parts.netloc or "\\" in v:
        raise ValueError("userinfo and backslashes are not allowed")
    if any(c.isspace() or not c.isprintable() for c in v):
        raise ValueError("whitespace and control characters are not allowed")
    parts.port  # raises ValueError for an invalid port
    return v


AssessmentId = Annotated[str, Field(pattern=r"^A-[a-z0-9]{4,32}$")]
FindingId = Annotated[str, Field(pattern=r"^F-[a-z0-9]{4,32}$")]
TargetUrl = Annotated[str, Field(max_length=2000), AfterValidator(_url)]
RepoPath = Annotated[str, Field(min_length=1, max_length=4096)]
ExcludedPaths = Annotated[list[Annotated[str, Field(pattern=r"^/", max_length=500)]], Field(max_length=100)]
Environment = Literal["local", "staging", "production"]
Profile = Literal["passive_only", "safe_active", "dry_run", "custom"]
Category = Literal["configuration", "authentication", "authorization"]
Check = Literal["static", "secrets", "dependencies", "vibe_guard"]
Status = Literal["confirmed", "likely", "potential", "informational", "false_positive", "unable_to_verify"]
Cursor = Annotated[str, Field(max_length=200)]
PageSize = Annotated[int, Field(ge=1, le=100)]


class Limits(Strict):
    rps: Annotated[int, Field(ge=1, le=20)] | None = None
    concurrency: Annotated[int, Field(ge=1, le=4)] | None = None
    total_requests: Annotated[int, Field(ge=1, le=10_000)] | None = None


class RepositoryTarget(Strict):
    mode: Literal["repository_audit"]
    repository_path: RepoPath


class LiveTarget(Strict):
    mode: Literal["live"]
    target_url: TargetUrl
    environment: Environment
    profile: Profile
    limits: Limits | None = None
    excluded_paths: ExcludedPaths | None = None


class CombinedTarget(LiveTarget):
    mode: Literal["combined"]
    repository_path: RepoPath


class Base(Strict):
    schema_version: Literal["2.0"]


class GetCapabilities(Base):
    pass


class InitializeAssessment(Base):
    target: Annotated[RepositoryTarget | LiveTarget | CombinedTarget, Field(discriminator="mode")]


class ByAssessment(Base):
    assessment_id: AssessmentId


class AuditRepository(ByAssessment):
    checks: Annotated[list[Check], Field(min_length=1, max_length=4), AfterValidator(_unique)] | None = None


class RunAssessment(ByAssessment):
    dry_run: bool
    categories: Annotated[list[Category], Field(min_length=1, max_length=3), AfterValidator(_unique)] | None = None


class GetStatus(Base):
    assessment_id: AssessmentId | None = None
    cursor: Cursor | None = None
    limit: PageSize = 25


class GetFindings(ByAssessment):
    status: Annotated[list[Status], Field(max_length=6), AfterValidator(_unique)] | None = None
    min_severity: Literal["critical", "high", "medium", "low", "info"] | None = None
    cursor: Cursor | None = None
    limit: PageSize = 25


class ByFinding(Base):
    finding_id: FindingId


class GenerateReport(ByAssessment):
    format: Literal["markdown", "json", "html", "pdf"]
    audience: Literal["developer", "technical"] | None = None


class StopOne(Strict):
    kind: Literal["assessment"]
    assessment_id: AssessmentId


class StopAll(Strict):
    kind: Literal["all"]


class StopAssessment(Base):
    target: Annotated[StopOne | StopAll, Field(discriminator="kind")]
    reason_code: Literal["user_request", "unexpected_behavior", "safety_concern"]


class ExplainFinding(ByFinding):
    level: Literal["developer", "technical"] | None = None


TOOL_INPUTS: dict[str, type[Base]] = {
    "sentinel_get_capabilities": GetCapabilities,
    "sentinel_initialize_assessment": InitializeAssessment,
    "sentinel_discover_application": ByAssessment,
    "sentinel_audit_repository": AuditRepository,
    "sentinel_run_assessment": RunAssessment,
    "sentinel_get_assessment_status": GetStatus,
    "sentinel_get_findings": GetFindings,
    "sentinel_validate_finding": ByFinding,
    "sentinel_retest_finding": ByFinding,
    "sentinel_generate_report": GenerateReport,
    "sentinel_stop_assessment": StopAssessment,
    "sentinel_explain_finding": ExplainFinding,
}
