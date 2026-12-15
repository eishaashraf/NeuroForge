"""Stage 1 Exposure HTTP service using only the Python standard library."""

from __future__ import annotations

import copy
import json
import os
import re
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit


FORMAT = "starfield-exposure-stage-1-v1"
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
STATE_PATH = Path(os.environ.get("STATE_PATH", Path(__file__).with_name(".state.json")))
LOCK = threading.RLock()


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def response(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


def fail(status: int, code: str, message: str) -> None:
    raise ApiError(status, code, message)


def empty_state() -> dict:
    return {
        "format": FORMAT,
        "high_day": 0,
        "sequence": 0,
        "teams": {},
        "deployments": {},
        "tokens": {},
        "ever_tokens": [],
        "releases": [],
        "advisories": {},
        "open_exposures": {},
        "closed_exposures": [],
        "plans": {},
        "idempotency": {},
    }


def load_state() -> dict:
    if not STATE_PATH.exists():
        return empty_state()
    try:
        state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        validate_state_document(state)
        return state
    except Exception as exc:
        raise RuntimeError(f"Cannot load service state at {STATE_PATH}: {exc}") from exc


def save_state(state: dict) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(state, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    fd, temp_name = tempfile.mkstemp(prefix=STATE_PATH.name + ".", suffix=".tmp", dir=STATE_PATH.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, STATE_PATH)
        if os.name != "nt":
            dir_fd = os.open(STATE_PATH.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def validate_state_document(state: object) -> None:
    keys = {
        "format", "high_day", "sequence", "teams", "deployments", "tokens", "ever_tokens",
        "releases", "advisories", "open_exposures", "closed_exposures", "plans", "idempotency",
    }
    if not isinstance(state, dict) or set(state) != keys or state.get("format") != FORMAT:
        fail(422, "validation_failed", "Invalid state document")
    if not is_int(state["high_day"]) or state["high_day"] < 0 or not is_int(state["sequence"]) or state["sequence"] < 0:
        fail(422, "validation_failed", "Invalid state document")
    map_fields = ("teams", "deployments", "tokens", "advisories", "open_exposures", "plans", "idempotency")
    if any(not isinstance(state[field], dict) for field in map_fields):
        fail(422, "validation_failed", "Invalid state document")
    list_fields = ("ever_tokens", "releases", "closed_exposures")
    if any(not isinstance(state[field], list) for field in list_fields):
        fail(422, "validation_failed", "Invalid state document")
    try:
        ever_tokens = [require_string(token) for token in state["ever_tokens"]]
        if len(set(ever_tokens)) != len(ever_tokens):
            fail(422, "validation_failed", "Invalid state document")

        role_counts = {"feed": 0, "scanner": 0, "ops": 0}
        team_tokens = set()
        for token, record in state["tokens"].items():
            require_string(token)
            if token not in ever_tokens:
                fail(422, "validation_failed", "Invalid state document")
            if not isinstance(record, dict):
                fail(422, "validation_failed", "Invalid state document")
            if record.get("role") in role_counts:
                object_fields(record, {"role", "caller"})
                if record["caller"] != record["role"]:
                    fail(422, "validation_failed", "Invalid state document")
                role_counts[record["role"]] += 1
            elif record.get("role") == "team":
                object_fields(record, {"role", "team_id", "caller"})
                team_id = require_id(record["team_id"])
                if record["caller"] != "team:" + team_id or team_id not in state["teams"]:
                    fail(422, "validation_failed", "Invalid state document")
                team_tokens.add(team_id)
            else:
                fail(422, "validation_failed", "Invalid state document")
        if role_counts != {"feed": 1, "scanner": 1, "ops": 1} or team_tokens != set(state["teams"]):
            fail(422, "validation_failed", "Invalid state document")
        for team_id, token in state["teams"].items():
            require_id(team_id)
            token = require_string(token)
            if state["tokens"].get(token) != {"role": "team", "team_id": team_id, "caller": "team:" + team_id}:
                fail(422, "validation_failed", "Invalid state document")

        for deployment_id, deployment in state["deployments"].items():
            require_id(deployment_id)
            deployment = object_fields(deployment, {"team_id", "criticality", "windows", "packages", "last_scan_day", "scans", "changes"})
            if deployment["team_id"] not in state["teams"] or not is_int(deployment["criticality"]) or not 1 <= deployment["criticality"] <= 5:
                fail(422, "validation_failed", "Invalid state document")
            windows = deployment["windows"]
            if not isinstance(windows, list) or not windows or any(not is_int(day) or not 0 <= day <= 6 for day in windows) or len(set(windows)) != len(windows):
                fail(422, "validation_failed", "Invalid state document")
            if not isinstance(deployment["packages"], list) or not isinstance(deployment["scans"], list) or not isinstance(deployment["changes"], list):
                fail(422, "validation_failed", "Invalid state document")
            for package in deployment["packages"]:
                package = object_fields(package, {"package", "version"})
                require_package(package["package"])
                parse_version(package["version"])
            if bool(deployment["scans"]) != (deployment["last_scan_day"] is not None):
                fail(422, "validation_failed", "Invalid state document")
            if deployment["last_scan_day"] is not None:
                require_day(deployment["last_scan_day"])
                if deployment["last_scan_day"] > state["high_day"] or deployment["scans"][-1]["packages"] != deployment["packages"]:
                    fail(422, "validation_failed", "Invalid state document")
            for scan in deployment["scans"]:
                scan = object_fields(scan, {"day", "sequence", "packages"})
                require_day(scan["day"])
                if scan["day"] > state["high_day"] or not is_int(scan["sequence"]) or not 1 <= scan["sequence"] <= state["sequence"] or not isinstance(scan["packages"], list):
                    fail(422, "validation_failed", "Invalid state document")
                for package in scan["packages"]:
                    package = object_fields(package, {"package", "version"})
                    require_package(package["package"])
                    parse_version(package["version"])
            for change in deployment["changes"]:
                if not isinstance(change, dict) or not {"day", "sequence"}.issubset(change) or not set(change).issubset({"day", "sequence", "criticality", "windows"}) or not ("criticality" in change or "windows" in change):
                    fail(422, "validation_failed", "Invalid state document")
                require_day(change["day"])
                if change["day"] > state["high_day"] or not is_int(change["sequence"]) or not 1 <= change["sequence"] <= state["sequence"]:
                    fail(422, "validation_failed", "Invalid state document")
                if "criticality" in change and (not is_int(change["criticality"]) or not 1 <= change["criticality"] <= 5):
                    fail(422, "validation_failed", "Invalid state document")
                if "windows" in change and (not isinstance(change["windows"], list) or not change["windows"] or any(not is_int(day) or not 0 <= day <= 6 for day in change["windows"]) or len(set(change["windows"])) != len(change["windows"])):
                    fail(422, "validation_failed", "Invalid state document")

        for release in state["releases"]:
            release = object_fields(release, {"package", "version", "day", "_order", "_seq"})
            require_package(release["package"])
            order = parse_version(release["version"])
            require_day(release["day"])
            if release["day"] > state["high_day"] or release["_order"] != list(order) or not is_int(release["_seq"]) or not 1 <= release["_seq"] <= state["sequence"]:
                fail(422, "validation_failed", "Invalid state document")

        for advisory_id, advisory in state["advisories"].items():
            require_id(advisory_id)
            advisory = object_fields(advisory, {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"})
            if advisory["advisory_id"] != advisory_id:
                fail(422, "validation_failed", "Invalid state document")
            require_package(advisory["package"])
            if not isinstance(advisory["ranges"], list) or not 1 <= len(advisory["ranges"]) <= 10:
                fail(422, "validation_failed", "Invalid state document")
            for value in advisory["ranges"]:
                valid_range(value)
            if not is_int(advisory["severity"]) or not 0 <= advisory["severity"] <= 100 or not is_int(advisory["likelihood"]) or not 0 <= advisory["likelihood"] <= 1000:
                fail(422, "validation_failed", "Invalid state document")
            require_day(advisory["published_day"])
            if advisory["published_day"] > state["high_day"] or (advisory["exploited_day"] is not None and (not is_int(advisory["exploited_day"]) or not advisory["published_day"] <= advisory["exploited_day"] <= state["high_day"])):
                fail(422, "validation_failed", "Invalid state document")

        for key, exposure in state["open_exposures"].items():
            exposure = object_fields(exposure, {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"})
            deployment_id = require_id(exposure["deployment_id"])
            advisory_id = require_id(exposure["advisory_id"])
            require_package(exposure["package"])
            parse_version(exposure["version"])
            require_day(exposure["opened_day"])
            deployment = state["deployments"].get(deployment_id)
            advisory = state["advisories"].get(advisory_id)
            if key != exposure_key(deployment_id, advisory_id) or deployment is None or advisory is None or exposure["package"] != advisory["package"] or not any(item["package"] == exposure["package"] and item["version"] == exposure["version"] for item in deployment["packages"]) or not is_exposed(exposure["version"], advisory) or exposure["fix_by"] != fix_by_day(exposure["opened_day"], advisory["severity"]):
                fail(422, "validation_failed", "Invalid state document")
        for exposure in state["closed_exposures"]:
            exposure = object_fields(exposure, {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by", "closed_day"})
            deployment_id = require_id(exposure["deployment_id"])
            advisory_id = require_id(exposure["advisory_id"])
            require_package(exposure["package"])
            parse_version(exposure["version"])
            require_day(exposure["opened_day"])
            require_day(exposure["closed_day"])
            advisory = state["advisories"].get(advisory_id)
            if deployment_id not in state["deployments"] or advisory is None or exposure["package"] != advisory["package"] or not exposure["opened_day"] <= exposure["closed_day"] <= state["high_day"] or exposure["fix_by"] != fix_by_day(exposure["opened_day"], advisory["severity"]):
                fail(422, "validation_failed", "Invalid state document")

        for day_key, plan in state["plans"].items():
            if not isinstance(day_key, str) or not re.fullmatch(r"0|[1-9][0-9]*", day_key):
                fail(422, "validation_failed", "Invalid state document")
            plan = object_fields(plan, {"day", "slots", "upgrades"})
            day = require_day(plan["day"])
            if str(day) != day_key or day > state["high_day"] or not is_int(plan["slots"]) or not 0 <= plan["slots"] <= 1000 or not isinstance(plan["upgrades"], list) or len(plan["upgrades"]) > plan["slots"]:
                fail(422, "validation_failed", "Invalid state document")
            chosen = set()
            for upgrade in plan["upgrades"]:
                upgrade = object_fields(upgrade, {"deployment_id", "package", "version"})
                deployment_id = require_id(upgrade["deployment_id"])
                package = require_package(upgrade["package"])
                parse_version(upgrade["version"])
                identity = (deployment_id, package)
                if deployment_id not in state["deployments"] or identity in chosen or not release_exists(state, package, upgrade["version"]):
                    fail(422, "validation_failed", "Invalid state document")
                chosen.add(identity)

        valid_callers = {"feed", "scanner", "ops"} | {"team:" + team_id for team_id in state["teams"]}
        for caller_key, entries in state["idempotency"].items():
            if caller_key not in valid_callers or not isinstance(entries, dict):
                fail(422, "validation_failed", "Invalid state document")
            for key, entry in entries.items():
                if not isinstance(key, str) or not 1 <= len(key) <= 200:
                    fail(422, "validation_failed", "Invalid state document")
                entry = object_fields(entry, {"path", "body", "status", "response"})
                if not isinstance(entry["path"], str) or not entry["path"].startswith("/") or not isinstance(entry["body"], str) or not is_int(entry["status"]) or not 100 <= entry["status"] <= 599:
                    fail(422, "validation_failed", "Invalid state document")
                json.loads(entry["body"])

        json.dumps(state, ensure_ascii=False, allow_nan=False)
    except ApiError:
        raise
    except Exception:
        fail(422, "validation_failed", "Invalid state document")


def is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def object_fields(value: object, required: set[str], optional: set[str] = frozenset()) -> dict:
    if not isinstance(value, dict):
        fail(422, "validation_failed", "Expected an object")
    keys = set(value)
    if not required.issubset(keys) or not keys.issubset(required | set(optional)):
        fail(422, "validation_failed", "Object has missing or unexpected fields")
    return value


def require_string(value: object, *, nonempty: bool = True) -> str:
    if not isinstance(value, str) or (nonempty and not value):
        fail(422, "validation_failed", "Expected a non-empty string")
    return value


def require_id(value: object) -> str:
    value = require_string(value)
    if not ID_RE.fullmatch(value):
        fail(422, "validation_failed", "Invalid identifier")
    return value


def require_package(value: object) -> str:
    value = require_string(value)
    if not PACKAGE_RE.fullmatch(value):
        fail(422, "validation_failed", "Invalid package name")
    return value


def require_day(value: object) -> int:
    if not is_int(value) or value < 0:
        fail(422, "validation_failed", "day must be a non-negative integer")
    return value


def parse_version(value: object) -> tuple[int, int, int]:
    value = require_string(value)
    match = VERSION_RE.fullmatch(value)
    if not match:
        fail(422, "validation_failed", "Invalid version")
    return tuple(int(part) for part in match.groups())


def valid_range(value: object) -> dict:
    value = object_fields(value, {"introduced", "fixed"})
    introduced = value["introduced"]
    fixed = value["fixed"]
    introduced_order = None if introduced is None else parse_version(introduced)
    fixed_order = None if fixed is None else parse_version(fixed)
    if introduced_order is not None and fixed_order is not None and introduced_order >= fixed_order:
        fail(422, "validation_failed", "Range introduced version must precede fixed version")
    return {"introduced": introduced, "fixed": fixed}


def in_range(version: str, value: dict) -> bool:
    order = parse_version(version)
    introduced = value["introduced"]
    fixed = value["fixed"]
    return (introduced is None or order >= parse_version(introduced)) and (
        fixed is None or order < parse_version(fixed)
    )


def validate_reset(body: object) -> dict:
    body = object_fields(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        fail(422, "validation_failed", "teams and deployments must be lists")

    teams: dict[str, str] = {}
    tokens: dict[str, dict] = {}
    ever_tokens: list[str] = []
    for raw in body["teams"]:
        raw = object_fields(raw, {"team_id", "token"})
        team_id = require_id(raw["team_id"])
        token = require_string(raw["token"])
        if team_id in teams or token in ever_tokens:
            fail(422, "validation_failed", "Team identifiers and tokens must be unique")
        teams[team_id] = token
        tokens[token] = {"role": "team", "team_id": team_id, "caller": "team:" + team_id}
        ever_tokens.append(token)

    deployment_specs: dict[str, dict] = {}
    for raw in body["deployments"]:
        raw = object_fields(raw, {"deployment_id", "team_id", "criticality", "windows"})
        deployment_id = require_id(raw["deployment_id"])
        team_id = require_id(raw["team_id"])
        if not is_int(raw["criticality"]) or not 1 <= raw["criticality"] <= 5:
            fail(422, "validation_failed", "criticality must be an integer from 1 to 5")
        windows = raw["windows"]
        if not isinstance(windows, list) or not windows:
            fail(422, "validation_failed", "windows must be a non-empty list")
        if any(not is_int(day) or not 0 <= day <= 6 for day in windows) or len(set(windows)) != len(windows):
            fail(422, "validation_failed", "windows must contain distinct integers from 0 to 6")
        if deployment_id in deployment_specs:
            fail(422, "validation_failed", "Deployment identifiers must be unique")
        deployment_specs[deployment_id] = {
            "team_id": team_id,
            "criticality": raw["criticality"],
            "windows": sorted(windows),
            "packages": [],
            "last_scan_day": None,
            "scans": [],
            "changes": [],
        }

    all_tokens = [require_string(body[name]) for name in ("feed_token", "scanner_token", "ops_token")]
    if len(set(ever_tokens + all_tokens)) != len(ever_tokens) + len(all_tokens):
        fail(422, "validation_failed", "Tokens must be unique")
    if any(deployment["team_id"] not in teams for deployment in deployment_specs.values()):
        fail(422, "validation_failed", "Every deployment must name a listed team")
    tokens[all_tokens[0]] = {"role": "feed", "caller": "feed"}
    tokens[all_tokens[1]] = {"role": "scanner", "caller": "scanner"}
    tokens[all_tokens[2]] = {"role": "ops", "caller": "ops"}
    ever_tokens.extend(all_tokens)

    state = empty_state()
    state["teams"] = teams
    state["deployments"] = deployment_specs
    state["tokens"] = tokens
    state["ever_tokens"] = ever_tokens
    return state


def validate_release(body: object) -> dict:
    body = object_fields(body, {"package", "version", "day"})
    return {"package": require_package(body["package"]), "version": body["version"], "day": require_day(body["day"]), "_order": parse_version(body["version"])}


def validate_advisory(body: object) -> dict:
    body = object_fields(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"})
    advisory_id = require_id(body["advisory_id"])
    package = require_package(body["package"])
    ranges = body["ranges"]
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
        fail(422, "validation_failed", "ranges must contain 1 to 10 items")
    ranges = [valid_range(value) for value in ranges]
    severity = body["severity"]
    likelihood = body["likelihood"]
    if not is_int(severity) or not 0 <= severity <= 100:
        fail(422, "validation_failed", "severity must be an integer from 0 to 100")
    if not is_int(likelihood) or not 0 <= likelihood <= 1000:
        fail(422, "validation_failed", "likelihood must be an integer from 0 to 1000")
    return {
        "advisory_id": advisory_id, "package": package, "ranges": ranges,
        "severity": severity, "likelihood": likelihood, "day": require_day(body["day"]),
    }


def validate_scan(body: object) -> dict:
    body = object_fields(body, {"day", "packages"})
    packages = body["packages"]
    if not isinstance(packages, list):
        fail(422, "validation_failed", "packages must be a list")
    checked = []
    seen = set()
    for raw in packages:
        raw = object_fields(raw, {"package", "version"})
        package = require_package(raw["package"])
        version = raw["version"]
        order = parse_version(version)
        if package in seen:
            fail(422, "validation_failed", "A package may appear only once in a scan")
        seen.add(package)
        checked.append({"package": package, "version": version, "_order": order})
    checked.sort(key=lambda item: item["package"])
    return {"day": require_day(body["day"]), "packages": checked}


def validate_change(body: object) -> dict:
    body = object_fields(body, {"day"}, {"criticality", "windows"})
    if "criticality" not in body and "windows" not in body:
        fail(422, "validation_failed", "A change must include criticality or windows")
    result = {"day": require_day(body["day"])}
    if "criticality" in body:
        criticality = body["criticality"]
        if not is_int(criticality) or not 1 <= criticality <= 5:
            fail(422, "validation_failed", "criticality must be an integer from 1 to 5")
        result["criticality"] = criticality
    if "windows" in body:
        windows = body["windows"]
        if not isinstance(windows, list) or not windows or any(not is_int(day) or not 0 <= day <= 6 for day in windows) or len(set(windows)) != len(windows):
            fail(422, "validation_failed", "windows must contain distinct integers from 0 to 6")
        result["windows"] = sorted(windows)
    return result


def validate_exploited(body: object) -> dict:
    body = object_fields(body, {"day"})
    return {"day": require_day(body["day"])}


def validate_plan(body: object) -> dict:
    body = object_fields(body, {"day", "slots"})
    slots = body["slots"]
    if not is_int(slots) or not 0 <= slots <= 1000:
        fail(422, "validation_failed", "slots must be an integer from 0 to 1000")
    return {"day": require_day(body["day"]), "slots": slots}


def validate_token_rotation(body: object) -> dict:
    if not isinstance(body, dict):
        fail(422, "validation_failed", "Expected an object")
    if "role" in body:
        body = object_fields(body, {"role", "token", "day"})
        if body["role"] not in ("feed", "scanner"):
            fail(422, "validation_failed", "role must be feed or scanner")
        return {"role": body["role"], "token": require_string(body["token"]), "day": require_day(body["day"])}
    if "team_id" in body:
        body = object_fields(body, {"team_id", "token", "day"})
        return {"team_id": require_id(body["team_id"]), "token": require_string(body["token"]), "day": require_day(body["day"])}
    fail(422, "validation_failed", "Token rotation must name a feed, scanner, or team")


def next_sequence(state: dict) -> int:
    state["sequence"] += 1
    return state["sequence"]


def release_exists(state: dict, package: str, version: str) -> bool:
    order = parse_version(version)
    return any(item["package"] == package and tuple(item["_order"]) == order for item in state["releases"])


def current_criticality(deployment: dict) -> int:
    return deployment["criticality"]


def current_inventory(deployment: dict) -> list[dict]:
    return deployment["packages"]


def is_exposed(version: str, advisory: dict) -> bool:
    return any(in_range(version, value) for value in advisory["ranges"])


def exposure_key(deployment_id: str, advisory_id: str) -> str:
    return deployment_id + "\x1f" + advisory_id


def fix_by_day(opened_day: int, severity: int) -> int:
    if severity >= 90:
        delay = 7
    elif severity >= 70:
        delay = 30
    elif severity >= 40:
        delay = 90
    else:
        delay = 180
    return opened_day + delay


def close_exposure(state: dict, key: str, day: int) -> None:
    exposure = state["open_exposures"].pop(key)
    exposure["closed_day"] = day
    state["closed_exposures"].append(exposure)


def reconcile_deployment(state: dict, deployment_id: str, day: int) -> None:
    deployment = state["deployments"][deployment_id]
    desired: dict[str, tuple[str, str, dict]] = {}
    for installed in current_inventory(deployment):
        package = installed["package"]
        version = installed["version"]
        for advisory_id, advisory in state["advisories"].items():
            if advisory["package"] == package and is_exposed(version, advisory):
                key = exposure_key(deployment_id, advisory_id)
                desired[key] = (package, version, advisory)

    for key in [key for key in state["open_exposures"] if key.startswith(deployment_id + "\x1f")]:
        if key not in desired:
            close_exposure(state, key, day)
        else:
            state["open_exposures"][key]["version"] = desired[key][1]

    for key, (package, version, advisory) in desired.items():
        if key not in state["open_exposures"]:
            opened_day = day
            state["open_exposures"][key] = {
                "deployment_id": deployment_id,
                "advisory_id": advisory["advisory_id"],
                "package": package,
                "version": version,
                "opened_day": opened_day,
                "fix_by": fix_by_day(opened_day, advisory["severity"]),
            }


def reconcile_new_advisory(state: dict, advisory_id: str, day: int) -> None:
    advisory = state["advisories"][advisory_id]
    package = advisory["package"]
    for deployment_id, deployment in state["deployments"].items():
        installed = next((item for item in current_inventory(deployment) if item["package"] == package), None)
        if installed is None or not is_exposed(installed["version"], advisory):
            continue
        key = exposure_key(deployment_id, advisory_id)
        if key not in state["open_exposures"]:
            state["open_exposures"][key] = {
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "package": package,
                "version": installed["version"],
                "opened_day": day,
                "fix_by": fix_by_day(day, advisory["severity"]),
            }


def exposure_view(state: dict, exposure: dict) -> dict:
    advisory = state["advisories"][exposure["advisory_id"]]
    return {
        "deployment_id": exposure["deployment_id"],
        "advisory_id": exposure["advisory_id"],
        "package": exposure["package"],
        "version": exposure["version"],
        "opened_day": exposure["opened_day"],
        "fix_by": exposure["fix_by"],
        "exploited": advisory["exploited_day"] is not None,
        "overdue": state["high_day"] > exposure["fix_by"],
    }


def weight_for(state: dict, exposure: dict, day: int) -> int:
    advisory = state["advisories"][exposure["advisory_id"]]
    deployment = state["deployments"][exposure["deployment_id"]]
    exploited_factor = 10 if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day else 1
    overdue_factor = 5 if day > exposure["fix_by"] else 1
    return current_criticality(deployment) * advisory["severity"] * exploited_factor * overdue_factor


def sorted_exposures(state: dict) -> list[dict]:
    return sorted(state["open_exposures"].values(), key=lambda item: (item["deployment_id"], item["advisory_id"]))


def plan_for(state: dict, day: int, slots: int) -> dict:
    exposures = [
        item for item in state["open_exposures"].values()
        if day % 7 in state["deployments"][item["deployment_id"]]["windows"]
    ]
    exposures.sort(key=lambda item: (-weight_for(state, item, day), item["deployment_id"], item["advisory_id"]))
    upgrades: list[dict] = []
    chosen: set[tuple[str, str]] = set()

    for exposure in exposures:
        if len(upgrades) >= slots:
            break
        deployment_id = exposure["deployment_id"]
        package = exposure["package"]
        identity = (deployment_id, package)
        if identity in chosen:
            continue
        installed = next(
            item for item in current_inventory(state["deployments"][deployment_id])
            if item["package"] == package
        )
        current_order = parse_version(installed["version"])
        advisory = state["advisories"][exposure["advisory_id"]]
        candidates = [
            release for release in state["releases"]
            if release["package"] == package
            and release["day"] <= day
            and tuple(release["_order"]) > current_order
            and not is_exposed(release["version"], advisory)
        ]
        if not candidates:
            continue
        target = min(candidates, key=lambda item: tuple(item["_order"]))
        upgrades.append({"deployment_id": deployment_id, "package": package, "version": target["version"]})
        chosen.add(identity)

    return {"day": day, "slots": slots, "upgrades": upgrades}


def validate_token_header(headers, state: dict) -> dict:
    authorization = headers.get("Authorization")
    if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
        fail(401, "unauthenticated", "A bearer token is required")
    token = authorization[len("Bearer "):]
    if not token or token not in state["tokens"]:
        fail(401, "unauthenticated", "Unknown bearer token")
    return state["tokens"][token]


def caller_allowed(caller: dict, route: dict) -> bool:
    role = caller["role"]
    allowed = route["allowed"]
    return role in allowed


def body_json(handler) -> object:
    raw_length = handler.headers.get("Content-Length", "0")
    try:
        length = int(raw_length)
    except (TypeError, ValueError):
        fail(422, "validation_failed", "Invalid Content-Length")
    if length < 0:
        fail(422, "validation_failed", "Invalid Content-Length")
    raw = handler.rfile.read(length) if length else b""
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        fail(422, "validation_failed", "Malformed JSON body")


def canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def ensure_idempotency_key(headers) -> str:
    key = headers.get("Idempotency-Key")
    if not isinstance(key, str) or not 1 <= len(key) <= 200:
        fail(422, "validation_failed", "A valid Idempotency-Key is required")
    return key


def run_idempotent_write(path: str, body: dict, caller: dict, key: str, day: int, action) -> tuple[int, object]:
    global STATE
    caller_key = caller["caller"]
    previous = STATE["idempotency"].get(caller_key, {}).get(key)
    body_text = canonical_json(body)
    if previous is not None:
        if previous["path"] == path and previous["body"] == body_text:
            return previous["status"], copy.deepcopy(previous["response"])
        fail(409, "idempotency_key_reuse", "Idempotency-Key was used with a different body or path")

    working = copy.deepcopy(STATE)
    try:
        if day < working["high_day"]:
            fail(409, "stale_time", "Request day is lower than the highest accepted day")
        status, response = action(working)
        if status in (200, 201):
            working["high_day"] = max(working["high_day"], day)
    except ApiError as error:
        status, response = error.status, error.response()

    working["idempotency"].setdefault(caller_key, {})[key] = {
        "path": path,
        "body": body_text,
        "status": status,
        "response": copy.deepcopy(response),
    }
    save_state(working)
    STATE = working
    return status, response


def match_route(method: str, path: str) -> dict | None:
    if method == "GET" and path == "/health":
        return {"name": "health", "public": True, "allowed": set()}
    if method == "POST" and path == "/_test/reset":
        return {"name": "reset", "public": True, "allowed": set()}
    if method == "GET" and path == "/_test/export":
        return {"name": "export", "public": True, "allowed": set()}
    if method == "POST" and path == "/_test/import":
        return {"name": "import", "public": True, "allowed": set()}
    if method == "POST" and path == "/releases":
        return {"name": "release", "allowed": {"feed"}}
    if method == "POST" and path == "/advisories":
        return {"name": "advisory_create", "allowed": {"feed"}}
    match = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
    if method == "POST" and match:
        return {"name": "exploited", "allowed": {"feed"}, "advisory_id": unquote(match.group(1))}
    match = re.fullmatch(r"/advisories/([^/]+)", path)
    if method == "GET" and match:
        return {"name": "advisory_get", "allowed": {"ops"}, "advisory_id": unquote(match.group(1))}
    match = re.fullmatch(r"/deployments/([^/]+)/scans", path)
    if method == "POST" and match:
        return {"name": "scan", "allowed": {"scanner"}, "deployment_id": unquote(match.group(1))}
    match = re.fullmatch(r"/deployments/([^/]+)/changes", path)
    if method == "POST" and match:
        return {"name": "change", "allowed": {"ops"}, "deployment_id": unquote(match.group(1))}
    match = re.fullmatch(r"/deployments/([^/]+)", path)
    if method == "GET" and match:
        return {"name": "deployment_get", "allowed": {"team", "ops"}, "deployment_id": unquote(match.group(1))}
    if method == "GET" and path == "/exposures":
        return {"name": "exposures", "allowed": {"team", "ops"}}
    if method == "POST" and path == "/plans":
        return {"name": "plan", "allowed": {"ops"}}
    if method == "POST" and path == "/tokens":
        return {"name": "token_rotation", "allowed": {"ops"}}
    if method == "GET" and path == "/summary":
        return {"name": "summary", "allowed": {"ops"}}
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "ExposureStage1/1.0"

    def do_GET(self) -> None:
        self.dispatch()

    def do_POST(self) -> None:
        self.dispatch()

    def do_PUT(self) -> None:
        self.dispatch()

    def do_DELETE(self) -> None:
        self.dispatch()

    def log_message(self, fmt: str, *args) -> None:
        print("%s - %s" % (self.address_string(), fmt % args), file=sys.stderr)

    def send_json(self, status: int, value: object = None) -> None:
        payload = b"" if status == 204 else json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def send_api_error(self, error: ApiError) -> None:
        self.send_json(error.status, error.response())

    def dispatch(self) -> None:
        global STATE
        try:
            parsed = urlsplit(self.path)
            route = match_route(self.command, parsed.path)
            if route is None:
                fail(404, "not_found", "Unknown endpoint")
            with LOCK:
                caller = None
                if not route.get("public", False):
                    caller = validate_token_header(self.headers, STATE)
                    if not caller_allowed(caller, route):
                        fail(403, "forbidden", "Caller is not allowed to make this request")

                self.check_path_identifiers(route, caller)

                if route["name"] == "health":
                    self.send_json(200, {"status": "ok"})
                    return
                if route["name"] == "reset":
                    state = validate_reset(body_json(self))
                    save_state(state)
                    STATE = state
                    self.send_json(204)
                    return
                if route["name"] == "import":
                    self.handle_import()
                    return
                if route["name"] == "export":
                    self.send_json(200, {"format": FORMAT, "state": copy.deepcopy(STATE)})
                    return
                if route["name"] == "exposures":
                    self.handle_exposures(parse_qs(parsed.query, keep_blank_values=True), caller)
                    return
                if route["name"] == "deployment_get":
                    self.send_json(200, {"deployment": self.deployment_record(STATE, route["deployment_id"])})
                    return
                if route["name"] == "advisory_get":
                    self.send_json(200, {"advisory": copy.deepcopy(STATE["advisories"][route["advisory_id"]])})
                    return
                if route["name"] == "summary":
                    self.send_json(200, self.summary(STATE))
                    return

                body = body_json(self)
                status, response = self.handle_write(route, body, caller)
                self.send_json(status, response)
        except ApiError as error:
            self.send_api_error(error)
        except Exception as error:
            print(f"Unhandled request error: {error!r}", file=sys.stderr)
            self.send_json(500, {"error": {"code": "internal_error", "message": "Internal server error"}})

    def check_path_identifiers(self, route: dict, caller: dict | None) -> None:
        name = route["name"]
        if "advisory_id" in route:
            advisory_id = route["advisory_id"]
            require_id(advisory_id)
            if advisory_id not in STATE["advisories"]:
                fail(404, "not_found", "Unknown advisory")
        if "deployment_id" in route:
            deployment_id = route["deployment_id"]
            require_id(deployment_id)
            deployment = STATE["deployments"].get(deployment_id)
            if deployment is None:
                fail(404, "not_found", "Unknown deployment")
            if caller is not None and caller["role"] == "team" and deployment["team_id"] != caller["team_id"]:
                fail(404, "not_found", "Unknown deployment")

    def handle_import(self) -> None:
        document = body_json(self)
        document = object_fields(document, {"format", "state"})
        if document["format"] != FORMAT:
            fail(422, "validation_failed", "Invalid state document")
        state = document["state"]
        validate_state_document(state)
        save_state(state)
        global STATE
        STATE = state
        self.send_json(204)

    @staticmethod
    def deployment_record(state: dict, deployment_id: str) -> dict:
        deployment = state["deployments"][deployment_id]
        return {
            "deployment_id": deployment_id,
            "team_id": deployment["team_id"],
            "criticality": deployment["criticality"],
            "windows": list(deployment["windows"]),
            "packages": copy.deepcopy(current_inventory(deployment)),
            "last_scan_day": deployment["last_scan_day"],
        }

    def handle_exposures(self, query: dict[str, list[str]], caller: dict) -> None:
        def value(name: str, default=None):
            values = query.get(name)
            return default if not values else values[0]

        deployment_id = value("deployment_id")
        if deployment_id is not None:
            deployment_id = require_id(deployment_id)
            deployment = STATE["deployments"].get(deployment_id)
            if deployment is None or (caller["role"] == "team" and deployment["team_id"] != caller["team_id"]):
                fail(404, "not_found", "Unknown deployment")

        limit_text = value("limit", "100")
        if not re.fullmatch(r"[0-9]+", limit_text):
            fail(422, "validation_failed", "limit must be an integer from 1 to 500")
        limit = int(limit_text)
        if not 1 <= limit <= 500:
            fail(422, "validation_failed", "limit must be an integer from 1 to 500")

        after_text = value("after")
        after = None
        if after_text is not None:
            parts = after_text.split("/")
            if len(parts) != 2:
                fail(422, "validation_failed", "after must contain two identifiers separated by /")
            after = (require_id(parts[0]), require_id(parts[1]))

        records = []
        for exposure in sorted_exposures(STATE):
            deployment = STATE["deployments"][exposure["deployment_id"]]
            if caller["role"] == "team" and deployment["team_id"] != caller["team_id"]:
                continue
            if deployment_id is not None and exposure["deployment_id"] != deployment_id:
                continue
            cursor = (exposure["deployment_id"], exposure["advisory_id"])
            if after is not None and cursor <= after:
                continue
            records.append(exposure_view(STATE, exposure))
        page = records[:limit]
        self.send_json(200, {"exposures": page, "has_more": len(records) > limit})

    @staticmethod
    def summary(state: dict) -> dict:
        exposures = list(state["open_exposures"].values())
        day = state["high_day"]
        return {
            "day": day,
            "open_exposures": len(exposures),
            "overdue": sum(day > item["fix_by"] for item in exposures),
            "exploited_open": sum(state["advisories"][item["advisory_id"]]["exploited_day"] is not None for item in exposures),
            "risk": sum(weight_for(state, item, day) for item in exposures),
        }

    def handle_write(self, route: dict, raw_body: object, caller: dict) -> tuple[int, object]:
        name = route["name"]
        if name == "token_rotation":
            body = validate_token_rotation(raw_body)
            day = body["day"]
            def action(state):
                if "team_id" in body:
                    team_id = body["team_id"]
                    if team_id not in state["teams"]:
                        fail(404, "not_found", "Unknown team")
                    caller_key = "team:" + team_id
                    response_token = {"team_id": team_id, "day": day}
                else:
                    role = body["role"]
                    caller_key = role
                    response_token = {"role": role, "day": day}

                token = body["token"]
                if token in state["ever_tokens"]:
                    fail(409, "token_taken", "Token has already been used")
                old_token = next(
                    (value for value, record in state["tokens"].items() if record["caller"] == caller_key),
                    None,
                )
                if old_token is None:
                    fail(404, "not_found", "Unknown token owner")
                state["tokens"].pop(old_token)
                if "team_id" in body:
                    state["teams"][team_id] = token
                    state["tokens"][token] = {"role": "team", "team_id": team_id, "caller": caller_key}
                else:
                    state["tokens"][token] = {"role": role, "caller": caller_key}
                state["ever_tokens"].append(token)
                return 200, {"token": response_token}
            return self.write_with_idempotency(route, body, caller, day, action)

        if name == "release":
            body = validate_release(raw_body)
            day = body["day"]
            def action(state):
                if release_exists(state, body["package"], body["version"]):
                    fail(409, "already_released", "Package version is already released")
                seq = next_sequence(state)
                record = {"package": body["package"], "version": body["version"], "day": day, "_order": list(body["_order"]), "_seq": seq}
                state["releases"].append(record)
                return 201, {"release": {"package": body["package"], "version": body["version"], "day": day}}
            return self.write_with_idempotency(route, body, caller, day, action)

        if name == "advisory_create":
            body = validate_advisory(raw_body)
            day = body["day"]
            def action(state):
                if body["advisory_id"] in state["advisories"]:
                    fail(409, "already_exists", "Advisory identifier already exists")
                advisory = {
                    "advisory_id": body["advisory_id"], "package": body["package"],
                    "ranges": copy.deepcopy(body["ranges"]), "severity": body["severity"],
                    "likelihood": body["likelihood"], "published_day": day, "exploited_day": None,
                }
                state["advisories"][body["advisory_id"]] = advisory
                next_sequence(state)
                reconcile_new_advisory(state, body["advisory_id"], day)
                return 201, {"advisory": copy.deepcopy(advisory)}
            return self.write_with_idempotency(route, body, caller, day, action)

        if name == "exploited":
            body = validate_exploited(raw_body)
            day = body["day"]
            advisory_id = route["advisory_id"]
            def action(state):
                advisory = state["advisories"][advisory_id]
                if advisory["exploited_day"] is not None:
                    fail(409, "already_exploited", "Advisory is already flagged as exploited")
                advisory["exploited_day"] = day
                next_sequence(state)
                return 200, {"advisory": copy.deepcopy(advisory)}
            return self.write_with_idempotency(route, body, caller, day, action)

        if name == "scan":
            body = validate_scan(raw_body)
            day = body["day"]
            deployment_id = route["deployment_id"]
            def action(state):
                for installed in body["packages"]:
                    if not release_exists(state, installed["package"], installed["version"]):
                        fail(409, "unknown_release", "Scan reports a package version that has not been released")
                deployment = state["deployments"][deployment_id]
                seq = next_sequence(state)
                inventory = [{"package": item["package"], "version": item["version"]} for item in body["packages"]]
                deployment["packages"] = inventory
                deployment["last_scan_day"] = day
                deployment["scans"].append({"day": day, "sequence": seq, "packages": copy.deepcopy(inventory)})
                reconcile_deployment(state, deployment_id, day)
                return 200, {"deployment": self.deployment_record(state, deployment_id)}
            return self.write_with_idempotency(route, body, caller, day, action)

        if name == "change":
            body = validate_change(raw_body)
            day = body["day"]
            deployment_id = route["deployment_id"]
            def action(state):
                deployment = state["deployments"][deployment_id]
                if "criticality" in body:
                    deployment["criticality"] = body["criticality"]
                if "windows" in body:
                    deployment["windows"] = list(body["windows"])
                seq = next_sequence(state)
                deployment["changes"].append({"day": day, "sequence": seq, **{k: body[k] for k in ("criticality", "windows") if k in body}})
                return 200, {"deployment": self.deployment_record(state, deployment_id)}
            return self.write_with_idempotency(route, body, caller, day, action)

        if name == "plan":
            body = validate_plan(raw_body)
            day = body["day"]
            def action(state):
                key = str(day)
                if key in state["plans"]:
                    fail(409, "already_planned", "A plan already exists for this day")
                plan = plan_for(state, day, body["slots"])
                state["plans"][key] = copy.deepcopy(plan)
                next_sequence(state)
                return 201, {"plan": plan}
            return self.write_with_idempotency(route, body, caller, day, action)

        fail(404, "not_found", "Unknown endpoint")

    def write_with_idempotency(self, route: dict, body: dict, caller: dict, day: int, action) -> tuple[int, object]:
        key = ensure_idempotency_key(self.headers)
        return run_idempotent_write(self.path, body, caller, key, day, action)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


STATE = load_state()


def main() -> None:
    port_text = os.environ.get("PORT", "8000")
    try:
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        raise SystemExit("PORT must be an integer from 1 to 65535")
    server = Server(("0.0.0.0", port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
