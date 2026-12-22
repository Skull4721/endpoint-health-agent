"""Compliance policy: loaded from YAML, evaluated as a pure function over a report.

Nothing in this module touches the database or the clock; the caller passes
``now``. That keeps every rule easy to test with hand-written reports.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from functools import cached_property
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from eha_agent.timeutil import parse_datetime


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1}[self.value]


class Outcome(StrEnum):
    PASS = "pass"  # noqa: S105 - not a password
    FAIL = "fail"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class PolicyError(ValueError):
    pass


# ----------------------------------------------------------------- rule params


class _Params(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, frozen=True)


class NoParams(_Params):
    pass


class DiskFreeParams(_Params):
    min_percent: float = Field(gt=0, lt=100)


class MaxDaysParams(_Params):
    max_days: float = Field(gt=0)


class AvEnabledParams(_Params):
    require_realtime: bool = True


class EncryptionParams(_Params):
    scope: Literal["system", "all"] = "system"


class LocalAdminsParams(_Params):
    allowed: list[str] = Field(min_length=1)


# ----------------------------------------------------------------- rule checks

Checks = dict[str, Any]
Verdict = tuple[Outcome, str]


def _data(checks: Checks, name: str) -> tuple[dict[str, Any] | None, str]:
    check = checks.get(name)
    if not check:
        return None, f"the agent did not report '{name}'"
    if check.get("status") != "ok" or check.get("data") is None:
        return None, f"could not read {name.replace('_', ' ')}: {check.get('error') or 'no data'}"
    return check["data"], ""


def _age_days(value: Any, now: datetime) -> float | None:
    try:
        stamp = parse_datetime(value)
    except (OverflowError, OSError, ValueError):
        return None
    if stamp is None:
        return None
    return (now - stamp).total_seconds() / 86400


def check_disk_free(params: DiskFreeParams, checks: Checks, ctx: EvalContext) -> Verdict:
    data, why = _data(checks, "disks")
    if data is None:
        return Outcome.UNKNOWN, why
    if not data["volumes"]:
        return Outcome.UNKNOWN, "no disk volumes reported"
    low = [v for v in data["volumes"] if v["free_percent"] < params.min_percent]
    if not low:
        return Outcome.PASS, f"all volumes have at least {params.min_percent:g}% free"
    details = ", ".join(f"{v['mount']} has {v['free_percent']:g}% free ({v['free_gb']:g} GB)" for v in low)
    return Outcome.FAIL, f"{details}; minimum is {params.min_percent:g}%"


def check_av_enabled(params: AvEnabledParams, checks: Checks, ctx: EvalContext) -> Verdict:
    data, why = _data(checks, "antivirus")
    if data is None:
        return Outcome.UNKNOWN, why
    product = data.get("product")
    if not product:
        return Outcome.FAIL, "no antivirus product detected"
    if not data.get("enabled"):
        mode = data.get("running_mode")
        suffix = f" (running mode: {mode})" if mode else ""
        return Outcome.FAIL, f"{product} is installed but not active{suffix}"
    if params.require_realtime and data.get("realtime_enabled") is None:
        return Outcome.UNKNOWN, f"{product} real-time protection was not reported"
    if params.require_realtime and data.get("realtime_enabled") is False:
        return Outcome.FAIL, f"{product} real-time protection is off"
    return Outcome.PASS, f"{product} is active"


def check_av_signatures(params: MaxDaysParams, checks: Checks, ctx: EvalContext) -> Verdict:
    data, why = _data(checks, "antivirus")
    if data is None:
        return Outcome.UNKNOWN, why
    if not data.get("product"):
        return Outcome.NOT_APPLICABLE, "no antivirus product (covered by the antivirus rule)"
    age = _age_days(data.get("signature_updated_at"), ctx.now)
    if age is not None:
        if age < 0:
            return Outcome.UNKNOWN, "signature date is in the future"
        if age > params.max_days:
            return Outcome.FAIL, f"signatures are {age:.1f} days old; maximum is {params.max_days:g}"
        return Outcome.PASS, f"signatures are {age:.1f} days old"
    up_to_date = data.get("signature_up_to_date")
    if up_to_date is True:
        return Outcome.PASS, f"{data['product']} reports its signatures are up to date"
    if up_to_date is False:
        return Outcome.FAIL, f"{data['product']} reports its signatures are out of date"
    return Outcome.UNKNOWN, "signature date not reported"


def check_firewall(params: NoParams, checks: Checks, ctx: EvalContext) -> Verdict:
    data, why = _data(checks, "firewall")
    if data is None:
        return Outcome.UNKNOWN, why
    profiles = data.get("profiles") or {}
    off = [name for name, on in profiles.items() if not on]
    required = {"Domain", "Private", "Public"}
    if data["enabled"] and ctx.os_family == "windows" and not off and not required.issubset(profiles):
        return Outcome.UNKNOWN, "missing Windows firewall profile"
    if data["enabled"] and (ctx.os_family != "windows" or not off):
        return Outcome.PASS, f"firewall is on ({data.get('backend') or 'unknown backend'})"
    if ctx.os_family == "windows" and off:
        return Outcome.FAIL, "firewall is off for profile(s): " + ", ".join(off)
    return Outcome.FAIL, "no active host firewall found (checked " + (", ".join(off) or "none") + ")"


def check_patch_age(params: MaxDaysParams, checks: Checks, ctx: EvalContext) -> Verdict:
    data, why = _data(checks, "patches")
    if data is None:
        return Outcome.UNKNOWN, why
    age = _age_days(data.get("last_installed_at"), ctx.now)
    if age is None:
        return Outcome.UNKNOWN, "last update date not reported"
    if age < 0:
        return Outcome.UNKNOWN, "last update date is in the future"
    last = data.get("last_update_id")
    label = f" ({last})" if last else ""
    if age > params.max_days:
        return Outcome.FAIL, f"last update installed {age:.0f} days ago{label}; maximum is {params.max_days:g}"
    return Outcome.PASS, f"last update installed {age:.0f} days ago{label}"


def check_encryption(params: EncryptionParams, checks: Checks, ctx: EvalContext) -> Verdict:
    data, why = _data(checks, "encryption")
    if data is None:
        return Outcome.UNKNOWN, why
    volumes = data["volumes"]
    if not volumes:
        return Outcome.UNKNOWN, "no encryption volumes reported"
    if params.scope == "system":
        volumes = [v for v in volumes if v["is_system"]]
        if not volumes:
            return Outcome.UNKNOWN, "system volume not found in encryption report"
    plain = [
        v
        for v in volumes
        if not v["encrypted"]
        or (
            data.get("backend") == "bitlocker"
            and (v.get("protection") != "On" or v.get("status") not in (None, "FullyEncrypted"))
        )
    ]
    if not plain:
        return Outcome.PASS, f"{'all volumes' if params.scope == 'all' else 'system volume'} encrypted"
    details = []
    for volume in plain:
        state = volume.get("protection")
        details.append(f"{volume.get('mount')}" + (f" (protection {state}, {volume.get('status')})" if state else ""))
    return Outcome.FAIL, "not encrypted: " + ", ".join(details)


def check_local_admins(params: LocalAdminsParams, checks: Checks, ctx: EvalContext) -> Verdict:
    data, why = _data(checks, "local_admins")
    if data is None:
        return Outcome.UNKNOWN, why
    short_host = ctx.hostname.split(".")[0]
    if not data["members"]:
        return Outcome.UNKNOWN, "no administrator inventory reported"
    normalize = str.casefold if ctx.os_family == "windows" else str
    patterns = [normalize(p.replace("{hostname}", short_host)) for p in params.allowed]
    unexpected = [
        m["name"]
        for m in data["members"]
        if (ctx.os_family == "linux" and m.get("source") == "uid0" and m["name"] != "root")
        or not any(fnmatch.fnmatchcase(normalize(m["name"]), p) for p in patterns)
    ]
    if unexpected:
        return Outcome.FAIL, "unexpected administrator(s): " + ", ".join(unexpected)
    return Outcome.PASS, f"{len(data['members'])} administrator(s), all expected"


def check_pending_reboot(params: NoParams, checks: Checks, ctx: EvalContext) -> Verdict:
    data, why = _data(checks, "pending_reboot")
    if data is None:
        return Outcome.UNKNOWN, why
    if data["pending"]:
        reasons = ", ".join(data.get("reasons") or []) or "unspecified"
        return Outcome.FAIL, f"reboot pending ({reasons})"
    return Outcome.PASS, "no reboot pending"


def check_uptime(params: MaxDaysParams, checks: Checks, ctx: EvalContext) -> Verdict:
    data, why = _data(checks, "uptime")
    if data is None:
        return Outcome.UNKNOWN, why
    days = data["uptime_days"]
    if days > params.max_days:
        return Outcome.FAIL, f"up for {days:.0f} days without a restart; maximum is {params.max_days:g}"
    return Outcome.PASS, f"up for {days:.1f} days"


@dataclass(frozen=True)
class RuleType:
    params: type[_Params]
    check: Callable[[Any, Checks, EvalContext], Verdict]


RULE_TYPES: dict[str, RuleType] = {
    "disk_free_percent": RuleType(DiskFreeParams, check_disk_free),
    "av_enabled": RuleType(AvEnabledParams, check_av_enabled),
    "av_signature_age": RuleType(MaxDaysParams, check_av_signatures),
    "firewall_enabled": RuleType(NoParams, check_firewall),
    "patch_age": RuleType(MaxDaysParams, check_patch_age),
    "encryption": RuleType(EncryptionParams, check_encryption),
    "local_admins": RuleType(LocalAdminsParams, check_local_admins),
    "pending_reboot": RuleType(NoParams, check_pending_reboot),
    "max_uptime": RuleType(MaxDaysParams, check_uptime),
}


# ------------------------------------------------------------------- the model


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9\-]*$", max_length=64)
    title: str
    type: str
    severity: Severity
    params: dict[str, Any] = Field(default_factory=dict)
    applies_to: list[Literal["windows", "linux"]] = Field(default_factory=lambda: ["windows", "linux"])
    on_unknown: Literal["warn", "fail"] = "warn"
    # Either one text for every OS, or separate guidance per OS family.
    fix: str | dict[Literal["windows", "linux"], str] = ""

    def fix_for(self, os_family: str) -> str:
        if isinstance(self.fix, str):
            return self.fix.strip()
        return self.fix.get(os_family, "").strip()

    @field_validator("type")
    @classmethod
    def _known_type(cls, value: str) -> str:
        if value not in RULE_TYPES:
            raise ValueError(f"unknown rule type '{value}' (known: {', '.join(sorted(RULE_TYPES))})")
        return value

    @cached_property
    def parsed_params(self) -> _Params:
        return RULE_TYPES[self.type].params.model_validate(self.params)


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1] = 1
    stale_after_hours: float = Field(default=24, gt=0, le=87600)
    rules: list[Rule] = Field(min_length=1)

    @field_validator("rules")
    @classmethod
    def _unique_ids_and_valid_params(cls, rules: list[Rule]) -> list[Rule]:
        seen: set[str] = set()
        for rule in rules:
            if rule.id in seen:
                raise ValueError(f"duplicate rule id '{rule.id}'")
            seen.add(rule.id)
            try:
                _ = rule.parsed_params
            except ValidationError as exc:
                raise ValueError(f"rule '{rule.id}': invalid params: {exc.errors()[0]['msg']}") from exc
        return rules

    def rule(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules if r.id == rule_id), None)


def load_policy(text: str) -> Policy:
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"policy is not valid YAML: {exc}") from exc
    try:
        return Policy.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(p) for p in first["loc"])
        raise PolicyError(f"invalid policy at {location or 'top level'}: {first['msg']}") from exc


# ------------------------------------------------------------------ evaluation


@dataclass(frozen=True)
class EvalContext:
    now: datetime
    os_family: str
    hostname: str


@dataclass(frozen=True)
class RuleResult:
    rule_id: str
    title: str
    severity: Severity
    outcome: Outcome
    reason: str
    fix: str


@dataclass
class Evaluation:
    results: list[RuleResult] = field(default_factory=list)

    @property
    def failing(self) -> list[RuleResult]:
        return sorted((r for r in self.results if r.outcome is Outcome.FAIL), key=lambda r: -r.severity.rank)

    @property
    def warnings(self) -> list[RuleResult]:
        return [r for r in self.results if r.outcome is Outcome.UNKNOWN]

    @property
    def compliant(self) -> bool:
        return not self.failing

    @property
    def worst_severity(self) -> Severity | None:
        failing = self.failing
        return failing[0].severity if failing else None


def evaluate(policy: Policy, payload: dict[str, Any], now: datetime) -> Evaluation:
    """Evaluate one stored report (as a dict) against the policy."""
    ctx = EvalContext(now=now, os_family=payload.get("os_family", ""), hostname=payload.get("hostname", ""))
    checks = payload.get("checks") or {}
    evaluation = Evaluation()
    for rule in policy.rules:
        if ctx.os_family not in rule.applies_to:
            continue
        outcome, reason = RULE_TYPES[rule.type].check(rule.parsed_params, checks, ctx)
        if outcome is Outcome.UNKNOWN and rule.on_unknown == "fail":
            outcome, reason = Outcome.FAIL, f"could not be verified: {reason}"
        evaluation.results.append(
            RuleResult(rule.id, rule.title, rule.severity, outcome, reason, rule.fix_for(ctx.os_family))
        )
    return evaluation
