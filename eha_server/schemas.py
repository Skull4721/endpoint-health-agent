"""Request schemas. The report schema is strict on structure and bounded in size.

Unknown fields inside check data are ignored (so a newer agent can add fields
without breaking an older server); unknown top-level fields are rejected.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Generic, Literal, TypeVar
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator

Short = Annotated[str, StringConstraints(max_length=200, pattern=r"^[^\x00]*$")]
Name = Annotated[str, StringConstraints(min_length=1, max_length=256, pattern=r"^[^\x00]*$")]
Percent = Annotated[float, Field(ge=0, le=100)]
NonNegative = Annotated[float, Field(ge=0)]
Hostname = Annotated[str, StringConstraints(min_length=1, max_length=253, pattern=r"^[A-Za-z0-9][A-Za-z0-9.\-_]*$")]
OsFamily = Literal["windows", "linux"]


class Data(BaseModel):
    model_config = ConfigDict(extra="ignore", allow_inf_nan=False)


class OsData(Data):
    family: OsFamily
    name: Short
    version: Short | None = None
    build: Short | None = None
    kernel: Short | None = None
    architecture: Short | None = None
    distro_id: Short | None = None


class UptimeData(Data):
    boot_time: AwareDatetime | None = None
    uptime_days: NonNegative


class CpuMemoryData(Data):
    cpu_percent: Percent
    cpu_count: int | None = Field(default=None, ge=1, le=4096)
    memory_total_mb: int = Field(ge=0)
    memory_percent: Percent


class DiskVolume(Data):
    mount: Name
    fstype: Short | None = None
    total_gb: NonNegative
    free_gb: NonNegative
    free_percent: Percent


class DisksData(Data):
    volumes: list[DiskVolume] = Field(max_length=64)


class PendingRebootData(Data):
    pending: bool
    reasons: list[Short] = Field(default_factory=list, max_length=20)
    packages: list[Short] = Field(default_factory=list, max_length=500)
    signals: dict[Short, bool] = Field(default_factory=dict, max_length=16)


class PatchesData(Data):
    last_installed_at: AwareDatetime | None = None
    last_update_id: Short | None = None
    update_count: int | None = Field(default=None, ge=0)
    source: Short | None = None


class FirewallData(Data):
    enabled: bool
    backend: Short | None = None
    profiles: dict[Short, bool] = Field(default_factory=dict, max_length=16)


class AntivirusData(Data):
    product: Short | None = None
    enabled: bool
    realtime_enabled: bool | None = None
    running_mode: Short | None = None
    signature_version: Short | None = None
    signature_updated_at: AwareDatetime | None = None
    signature_age_days: float | None = None
    signature_up_to_date: bool | None = None
    source: Short | None = None


class EncryptionVolume(Data):
    mount: Short | None = None
    is_system: bool
    encrypted: bool
    protection: Short | None = None
    status: Short | None = None
    method: Short | None = None
    device: Short | None = None


class EncryptionData(Data):
    backend: Short | None = None
    system_volume_encrypted: bool | None = None
    all_encrypted: bool
    volumes: list[EncryptionVolume] = Field(max_length=64)


class AdminMember(Data):
    name: Name
    kind: Short | None = None
    source: Short | None = None


class LocalAdminsData(Data):
    members: list[AdminMember] = Field(max_length=500)
    source: Short | None = None


class UsersData(Data):
    users: list[Short] = Field(max_length=200)


class CheckStatus(StrEnum):
    OK = "ok"
    UNKNOWN = "unknown"


T = TypeVar("T", bound=Data)


class Check(BaseModel, Generic[T]):
    model_config = ConfigDict(extra="forbid")

    status: CheckStatus
    data: T | None = None
    error: Annotated[str, StringConstraints(max_length=500, pattern=r"^[^\x00]*$")] | None = None

    @model_validator(mode="after")
    def _data_matches_status(self) -> Check[T]:
        if self.status is CheckStatus.OK and self.data is None:
            raise ValueError("status 'ok' requires data")
        if self.status is CheckStatus.UNKNOWN and self.data is not None:
            raise ValueError("status 'unknown' must not carry data")
        return self


class Checks(BaseModel):
    """A missing check is treated the same as one reported as unknown."""

    model_config = ConfigDict(extra="forbid")

    os: Check[OsData] | None = None
    uptime: Check[UptimeData] | None = None
    cpu_memory: Check[CpuMemoryData] | None = None
    disks: Check[DisksData] | None = None
    pending_reboot: Check[PendingRebootData] | None = None
    patches: Check[PatchesData] | None = None
    firewall: Check[FirewallData] | None = None
    antivirus: Check[AntivirusData] | None = None
    encryption: Check[EncryptionData] | None = None
    local_admins: Check[LocalAdminsData] | None = None
    logged_in_users: Check[UsersData] | None = None


class ReportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    report_id: UUID
    agent_version: Annotated[str, StringConstraints(max_length=32, pattern=r"^[^\x00]*$")]
    collected_at: AwareDatetime
    hostname: Hostname
    os_family: OsFamily
    checks: Checks

    @model_validator(mode="after")
    def _consistent_family(self) -> ReportIn:
        os_check = self.checks.os
        if os_check and os_check.data and os_check.data.family != self.os_family:
            raise ValueError("OS check family disagrees with report")
        return self


class EnrollIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enrollment_code: Annotated[str, StringConstraints(min_length=8, max_length=64)]
    hostname: Hostname
    os_family: OsFamily


class EnrollOut(BaseModel):
    device_id: str
    device_token: str


class EnrollmentCodeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: Annotated[str, StringConstraints(max_length=200, pattern=r"^[^\x00]*$")] | None = None
    ttl_hours: int | None = Field(default=None, ge=1, le=24 * 30)


class EnrollmentCodeOut(BaseModel):
    code: str
    expires_at: datetime
    label: str | None


class IngestOut(BaseModel):
    status: Literal["accepted"]
    compliance: str
    failing_rules: list[str]
