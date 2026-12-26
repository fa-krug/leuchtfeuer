"""SQLAlchemy models. Importing this package registers every table on ``Base.metadata``."""

from app.models.audit import AuditEvent
from app.models.findings import Finding, FindingOccurrence, Rule, TriageDecision
from app.models.jobs import Job, SchedulerState, WorkerHeartbeat
from app.models.problems import (
    Delivery,
    Event,
    LogPattern,
    Problem,
    ServiceVersion,
    Subscription,
    UnknownService,
)
from app.models.projects import (
    DependencyHold,
    KpiSnapshot,
    KpiState,
    MeasurementProfile,
    ProfileVersion,
    Project,
    Repository,
)
from app.models.releases import Package, Release, ReleaseImage, VulnerabilityMatch
from app.models.scans import Scan, ScanArtifact
from app.models.settings import Setting
from app.models.tokens import ApiToken
from app.models.users import CliLogin, ProjectMember, User, UserSession

__all__ = [
    "ApiToken",
    "AuditEvent",
    "CliLogin",
    "Delivery",
    "DependencyHold",
    "Event",
    "Finding",
    "FindingOccurrence",
    "Job",
    "KpiSnapshot",
    "KpiState",
    "LogPattern",
    "MeasurementProfile",
    "Package",
    "Problem",
    "ProfileVersion",
    "Project",
    "ProjectMember",
    "Release",
    "ReleaseImage",
    "Repository",
    "Rule",
    "Scan",
    "ScanArtifact",
    "SchedulerState",
    "ServiceVersion",
    "Setting",
    "Subscription",
    "TriageDecision",
    "UnknownService",
    "User",
    "UserSession",
    "VulnerabilityMatch",
    "WorkerHeartbeat",
]
