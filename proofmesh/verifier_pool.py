"""Durable compiler queue for a single HTTP coordinator and outbound workers."""

import hashlib
import json
import math
import os
import re
import sys
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict

from . import __version__
from .admission import AdmissionPolicy, SHA256, WORKER
from .certificates import CertificateQueue
from .overlays import MODULE_REF, latest_pins, overlay_plan, overlay_profile, sha256, module_manifest, version_hash
from .updater import is_newer_version, parse_semver
from .db import ProofMeshDB
from .verifier import VerificationChecks, VerifyResult, configured_timeout, prepare_source
from .verifier_modules import (BUILD_FIELDS, BUILD_REF, INVENTORY_FIELDS, IMAGE_ID, IMAGE_ID_FIELDS, MAX_INVENTORY_PARTS, MAX_MODULE_COUNT, MAX_MODULE_NAME_LENGTH,
                               MAX_STAGED_BYTES, MODULE_NAME, extension_imports, valid_module_metadata,
                               worker_supports_imports, worker_supports_profile)


KINDS = ("L1", "L2", "AXIOMS")
JOB_CLASSES = ("SHORT", "LONG")
STATUSES = ("QUEUED", "CLAIMED", "DONE", "FAILED", "EXPIRED")
BASE_KINDS = ("L1", "AXIOMS")
JOB_RECLAIM_GRACE = 60
DECLARED_KINDS = """CASE WHEN json_type(capabilities,'$.kinds')='array'
                         THEN json_extract(capabilities,'$.kinds') END AS kinds"""
LONG_RESERVE = "COALESCE(json_extract(worker.capabilities,'$.reserve_short_slot'),0)"
WORKER_LEASE_COUNT = """(
    (SELECT count(*) FROM verification_jobs AS job WHERE job.status='CLAIMED'
     AND job.worker_id=worker.worker_id AND job.lease_expires_at>{now}) +
    (SELECT count(*) FROM certificate_jobs AS job JOIN verifier_admissions AS grant
     ON grant.token_hash=job.worker_admission WHERE job.status='CLAIMED'
     AND job.worker_id=worker.worker_id AND job.lease_expires_at>{now} AND grant.expires_at>{now})
    + (SELECT count(*) FROM module_build_jobs b WHERE b.worker_id=worker.worker_id AND b.status='CLAIMED'
       AND b.lease_expires_at>{now})
)"""
WORKER_HAS_SLOT = "max(worker.active_jobs, " + WORKER_LEASE_COUNT + ") < worker.max_concurrency - ({reserve})"


_verification_task = ContextVar("verification_task", default=None)


@contextmanager
def verification_task(task_id):
    token = _verification_task.set(task_id)
    try:
        yield
    finally:
        _verification_task.reset(token)


_requester = ContextVar("verification_requester", default=(None, None))
_overlay_pins = ContextVar("verification_overlay_pins", default=None)
_priority = ContextVar("verification_priority", default=0)


@contextmanager
def verification_requester(member_id, *, authenticated=True):
    token = _requester.set((member_id, member_id if authenticated else None))
    try:
        yield
    finally:
        _requester.reset(token)


@contextmanager
def verification_overlays(pins):
    token = _overlay_pins.set(pins)
    try:
        yield
    finally:
        _overlay_pins.reset(token)


@contextmanager
def verification_priority(priority):
    """Carry the owning task's priority into queued verifier jobs (0 is unclassified)."""
    if type(priority) is not int or not 0 <= priority <= 100:
        raise ValueError("priority must be an integer from 0 to 100")
    token = _priority.set(priority)
    try:
        yield
    finally:
        _priority.reset(token)


class LeaseConflict(ValueError):
    pass


def job_class_for(kind, source="", imports=(), *, long_source_bytes=0, long_import_count=0):
    if (kind == "L2" or (long_source_bytes and len(source.encode()) >= long_source_bytes)
            or (long_import_count and len(imports) >= long_import_count)):
        return "LONG"
    return "SHORT"


def module_build_key(backend, module, *environment):
    return hashlib.sha256(json.dumps([backend, module, *environment]).encode()).hexdigest()[:32]


def verdict_key(result):
    """Fields two independent replicas must agree on; timings naturally differ."""
    return (bool(result.ok), bool(result.guard_ok), tuple(result.errors), result.lean_error_digest,
            result.verifiable_fact, result.diagnostic, result.backend, bool(result.compiler_checked))


class JobAdmissionRejected(ValueError):
    """The Host rejected a verification request before creating a queue entry."""


def worker_identity(worker_id, backend):
    if not isinstance(worker_id, str) or not WORKER.fullmatch(worker_id):
        raise ValueError("invalid worker_id")
    if backend not in ("mock", "lean"):
        raise ValueError("backend must be lean or mock")


def worker_kinds(backend, version, declared):
    kinds = [kind for kind in KINDS if kind in (declared if isinstance(declared, list) else BASE_KINDS)]
    if backend == "lean" and (parse_semver(version) or ()) < (2, 10, 0):
        return [kind for kind in kinds if kind == "L2"]
    return kinds


def module_capabilities(capabilities):
    capabilities = dict(capabilities or {})
    for field in BUILD_FIELDS:
        if field not in capabilities:
            continue
        modules = capabilities[field]
        if (not isinstance(modules, list) or len(modules) > MAX_MODULE_COUNT
                or any(not isinstance(name, str) or len(name) > MAX_MODULE_NAME_LENGTH or not MODULE_NAME.fullmatch(name)
                       for name in modules)):
            raise ValueError(f"invalid verifier {field}")
        capabilities[field] = extension_imports(modules)
    for field in BUILD_FIELDS.values():
        if field in capabilities:
            builds = capabilities[field]
            if (not isinstance(builds, list) or len(builds) > MAX_MODULE_COUNT or
                    any(not isinstance(ref, str) or len(ref) > MAX_MODULE_NAME_LENGTH + 65
                        or not BUILD_REF.fullmatch(ref) for ref in builds)):
                raise ValueError(f"invalid verifier {field}")
            capabilities[field] = sorted(set(builds))
    for field in ("toolchain", "mathlib_rev"):
        if not valid_module_metadata(capabilities.get(field)):
            raise ValueError(f"invalid verifier {field}")
    for field in IMAGE_ID_FIELDS.values():
        if field in capabilities and (not isinstance(capabilities[field], str) or not IMAGE_ID.fullmatch(capabilities[field])):
            raise ValueError(f"invalid verifier {field}")
    return capabilities


def _restore_unscanned_images(conn, capabilities, worker_id, member_id, backend):
    missing = [field for field, id_field in IMAGE_ID_FIELDS.items() if field not in capabilities and id_field in capabilities]
    if not missing:
        return
    row = conn.execute("""SELECT capabilities FROM verifier_workers WHERE worker_id=? AND member_id IS ?
        AND backend=?""", (worker_id, member_id, backend)).fetchone()
    if row is None:
        return
    previous = json.loads(row["capabilities"])
    for field in missing:
        id_field = IMAGE_ID_FIELDS[field]
        if previous.get(id_field) == capabilities[id_field] and isinstance(previous.get(field), list):
            capabilities[field] = previous[field]
            if BUILD_FIELDS[field] in previous:
                capabilities[BUILD_FIELDS[field]] = previous[BUILD_FIELDS[field]]
            if field == "modules":
                capabilities.update({key: previous[key] for key in ("toolchain", "mathlib_rev") if key in previous})


def _stage_inventory(conn, batch, capabilities, worker_id, member_id, backend, trusted, now):
    if (not isinstance(batch, dict) or not isinstance(batch.get("id"), str)
            or not re.fullmatch(r"[0-9a-f]{32}", batch["id"])
            or type(batch.get("index")) is not int or type(batch.get("total")) is not int
            or not 0 <= batch["index"] < batch["total"] <= MAX_INVENTORY_PARTS):
        raise ValueError("invalid verifier inventory batch")
    index, total = batch["index"], batch["total"]
    if index == 0:
        # Bind the upload to its owner without advertising a partial inventory.
        conn.execute("""INSERT INTO verifier_workers(worker_id,member_id,backend,last_heartbeat_at)
            VALUES(?,?,?,0) ON CONFLICT(worker_id) DO NOTHING""", (worker_id, member_id, backend))
    owner = conn.execute("SELECT member_id FROM verifier_workers WHERE worker_id=?", (worker_id,)).fetchone()
    if owner is None or owner["member_id"] != member_id:
        raise ValueError("inventory batch requires a matching worker")
    if index == 0:
        conn.execute("DELETE FROM verifier_inventory_parts WHERE worker_id=?", (worker_id,))
    count, size = conn.execute("""SELECT count(*), coalesce(sum(length(inventory)),0) FROM verifier_inventory_parts
        WHERE worker_id=? AND batch_id=? AND total=? AND backend=? AND trusted=?""",
                               (worker_id, batch["id"], total, backend, trusted)).fetchone()
    if count != index:
        raise ValueError("incomplete or superseded verifier inventory batch")
    inventory = {field: capabilities[field] for field in INVENTORY_FIELDS if field in capabilities}
    encoded = json.dumps(inventory).encode()
    if size + len(encoded) > MAX_STAGED_BYTES:
        raise ValueError("verifier inventory batch exceeds storage limit")
    conn.execute("""INSERT INTO verifier_inventory_parts(worker_id,batch_id,part,total,backend,trusted,inventory,expires_at)
        VALUES(?,?,?,?,?,?,?,?)""", (worker_id, batch["id"], index, total, backend, trusted, encoded, now + 300))
    if index + 1 < total:
        return False
    for field in inventory:
        # SQLite sorts and deduplicates one field at a time across the completed batch.
        rows = conn.execute("""SELECT DISTINCT module.value FROM verifier_inventory_parts AS part,
            json_each(CAST(part.inventory AS TEXT),?) AS module WHERE part.worker_id=? ORDER BY module.value""",
                            ("$." + field, worker_id))
        capabilities[field] = [row[0] for row in rows]
    return True


def claim_filters(kinds=BASE_KINDS, classes=None):
    if not isinstance(kinds, (list, tuple)) or not kinds or any(k not in KINDS for k in kinds):
        raise ValueError("invalid job kinds")
    if classes is None:
        classes = JOB_CLASSES
    if (not isinstance(classes, (list, tuple)) or not classes
            or any(c not in JOB_CLASSES for c in classes)):
        raise ValueError("invalid job classes")
    return tuple(kinds), tuple(dict.fromkeys(classes))


def eligible_jobs(worker_id, member_id, backend, kinds, classes, now, personal, baseline_id=None, policy=None, *, task_id=None):
    """Claim ranking shared by the Worker and the read-only pilot."""
    slots = ",".join("?" for _ in kinds)
    class_slots = ",".join("?" for _ in classes)
    subset = worker_supports_imports("kind", "required_imports")
    query = f"""FROM verification_jobs WHERE status='QUEUED' AND backend=? AND kind IN ({slots})
        AND job_class IN ({class_slots})
        AND EXISTS(SELECT 1 FROM verifier_workers AS worker WHERE worker.worker_id=?
                   AND {WORKER_HAS_SLOT.format(now='?', reserve="(job_class='LONG') * " + LONG_RESERVE)} AND {subset}
                   AND {worker_supports_profile('kind', 'overlay_profile')}
                   AND (verification_jobs.backend='mock' OR (required_replicas<=1 AND blocked_on='[]') OR
                      (verification_jobs.baseline_id=? AND verification_jobs.baseline_id=json_extract(worker.capabilities, CASE WHEN kind='L2'
                       THEN '$.l2_modules_baseline_id' ELSE '$.modules_baseline_id' END) AND
                       json_extract(worker.capabilities,CASE WHEN kind='L2' THEN '$.l2_modules_image'
                       ELSE '$.modules_image' END) IN (SELECT value FROM json_each(?)))))
        AND NOT EXISTS (SELECT 1 FROM json_each(blocked_on) d JOIN module_build_jobs b
                        ON b.build_key=d.value WHERE b.status!='DONE')
        AND (required_replicas<=1 OR (? IS NOT NULL AND NOT EXISTS (SELECT 1 FROM
             json_each(verification_jobs.replica_members) AS replica WHERE replica.value=?)))"""
    params = [backend, *kinds, *classes, worker_id, now, now, now, now, policy.baseline_id if policy else None,
              json.dumps(sorted(policy.images)) if policy else "[]", member_id, member_id or ""]
    if task_id is not None:
        query += " AND task_id=? AND (expires_at IS NULL OR expires_at>?)"
        params.extend((task_id, now))
    if baseline_id is not None:
        query += " AND trust_tier='DRAFT' AND baseline_id=?"
        params.append(baseline_id)
    if personal:
        query += " AND trust_tier='DRAFT' AND preferred_member_id=? ORDER BY priority DESC,created_at,rowid"
        params.append(member_id)
    else:
        query += """ AND (preferred_member_id IS NULL OR preferred_member_id=? OR
            affinity_until IS NULL OR affinity_until<=?)
            ORDER BY CASE WHEN preferred_member_id=? THEN 0 ELSE 1 END,priority DESC,created_at,rowid"""
        params.extend((member_id, now, member_id))
    return query, params


def matching_workers(conn, *, backend, kind, required, requester, now, stale_seconds, policy, profile=None):
    subset = worker_supports_imports(":kind", ":required")
    rows = conn.execute(f"""SELECT worker_id, member_id, trusted, worker_version, {DECLARED_KINDS},
        json_type(capabilities,'$.only_own')='true' AS only_own FROM verifier_workers AS worker
        WHERE backend=:backend AND last_heartbeat_at>=:cutoff AND {subset}
        AND {worker_supports_profile(':kind', ':profile')}""",
                        dict(backend=backend, cutoff=now - stale_seconds, kind=kind, required=required, profile=profile))
    for worker in rows:
        if kind not in worker_kinds(backend, worker["worker_version"], json.loads(worker["kinds"] or "null")):
            continue
        if requester is not None and worker["member_id"] == requester:
            yield worker
        elif not worker["only_own"] and (
                worker["trusted"] or (backend == "lean" and policy
                                      and policy.has_current_grant(conn, worker["member_id"], worker["worker_id"], now))):
            yield worker


def available_own_worker(conn, *, backend, kind, requester, now, stale_seconds, required, profile=None):
    subset = "AND " + worker_supports_imports(":kind", ":required") if required is not None else ""
    slot = WORKER_HAS_SLOT.format(now=":now", reserve="0")
    rows = conn.execute(f"""SELECT worker_version, {DECLARED_KINDS}
        FROM verifier_workers AS worker WHERE backend=:backend AND member_id=:requester AND last_heartbeat_at>=:cutoff
        AND worker.active_jobs < worker.max_concurrency AND {slot} {subset} AND {worker_supports_profile(':kind', ':profile')}""",
                        dict(backend=backend, requester=requester, cutoff=now - stale_seconds, now=now, kind=kind,
                             required=required, profile=profile))
    return any(kind in worker_kinds(backend, row["worker_version"], json.loads(row["kinds"] or "null"))
               for row in rows)


def validated_result(payload):
    if not isinstance(payload, dict) or set(payload) != VerifyResult.__dataclass_fields__.keys():
        raise ValueError("expected VerifyResult fields")
    result = VerifyResult(**payload)
    if (any(type(v) is not bool for v in (result.ok, result.guard_ok, result.compiler_checked))
            or any(not isinstance(v, str) for v in (result.backend, result.diagnostic, result.verifiable_fact,
                                                     result.lean_error_digest))
            or not isinstance(result.errors, list) or any(not isinstance(e, str) for e in result.errors)
            or type(result.duration_ms) is not int):
        raise ValueError("invalid VerifyResult")
    peak = result.peak_rss_mb
    if peak is not None and (type(peak) not in (int, float) or not 0 <= peak <= sys.float_info.max):
        raise ValueError("invalid peak_rss_mb")
    result.ok = result.ok and result.guard_ok and not result.errors
    return result


def pool_status(db, mode, backend, worker_stale_seconds=90):
    with db.transaction(write=False) as conn:
        return pool_snapshot(conn, mode, backend, worker_stale_seconds, time.time())


def queue_metrics(conn):
    groups = {"by_class": {}, "by_worker": {}, "by_member": {}}
    for row in conn.execute("""SELECT j.job_class,a.worker_id,a.member_id,a.wait_seconds,a.expired,a.retry
            FROM verification_attempts a JOIN verification_jobs j USING(job_id)"""):
        for dimension, value in zip(groups, row[:3]):
            if value is None:
                continue
            waits, counts = groups[dimension].setdefault(value, ([], [0, 0]))
            waits.append(row[3])
            counts[0] += row[4]
            counts[1] += row[5]
    for dimension in groups.values():
        for key, (waits, counts) in dimension.items():
            waits.sort()
            n = len(waits)
            dimension[key] = dict(samples=n, p50_wait_seconds=round(waits[math.ceil(.5*n)-1], 3),
                                  p95_wait_seconds=round(waits[math.ceil(.95*n)-1], 3),
                                  expired_rate=round(counts[0]/n, 4), retry_rate=round(counts[1]/n, 4))
    return groups


def pool_snapshot(conn, mode, backend, worker_stale_seconds, now):
    jobs = dict.fromkeys(STATUSES, 0)
    workers = [dict(r) for r in conn.execute("SELECT * FROM verifier_workers ORDER BY worker_id")]
    jobs.update(conn.execute("SELECT status, count(*) FROM verification_jobs GROUP BY status"))
    waits = sorted(row[0] for row in conn.execute(
        "SELECT (first_claimed_at-created_at)*1000 FROM verification_jobs WHERE first_claimed_at IS NOT NULL"))

    def percentile(values, fraction):
        if not values:
            return None
        index = min(len(values) - 1, max(0, int(round(fraction * (len(values) - 1)))))
        return round(values[index], 1)

    waiting_count, waiting_max = conn.execute(
        "SELECT count(*),MAX((?-created_at)*1000) FROM verification_jobs WHERE status='QUEUED'", (now,)).fetchone()
    for worker in workers:
        worker["trusted"] = bool(worker["trusted"])
        worker["capabilities"] = json.loads(worker["capabilities"])
        worker["capabilities"].setdefault("only_own", False)
        if not worker["trusted"]:
            worker["capabilities"]["only_own"] = True
        online = now - worker["last_heartbeat_at"] <= worker_stale_seconds
        worker["update_available"] = is_newer_version(worker["worker_version"], __version__)
        worker["status"] = "ONLINE" if online else "STALE"
    build_counts = dict(conn.execute("SELECT status,count(*) FROM module_build_jobs GROUP BY status"))
    conflicts = conn.execute("SELECT count(*) FROM verification_jobs WHERE quorum_conflict=1").fetchone()[0]
    return dict(verifier_mode=mode, backend=backend, jobs=jobs, workers=workers, queue_metrics=queue_metrics(conn),
                module_builds=build_counts, quorum_conflicts=conflicts,
                online_workers=sum(w["status"] == "ONLINE" for w in workers),
                queue_wait_ms=dict(p50=percentile(waits, .5), p95=percentile(waits, .95),
                                   max=round(waits[-1], 1) if waits else None),
                queued=dict(count=waiting_count,
                            max_wait_ms=None if waiting_max is None else round(waiting_max, 1)))


class RemoteVerifier(VerificationChecks):
    mode = "remote"

    def __init__(self, db: ProofMeshDB, backend="lean", *, l1_timeout=None, l2_timeout=None, job_lease_ttl=60,
                 worker_stale_seconds=90, l2_enabled=False, affinity_grace_seconds=3.0,
                 max_in_flight_jobs_per_member=None, admission_policy=None, authoritative_replicas=None,
                 lease_cooldown_seconds=None, long_source_bytes=None, long_import_count=None):
        if backend not in ("lean", "mock"):
            raise ValueError("backend must be lean or mock")
        for value in (job_lease_ttl, worker_stale_seconds):
            if type(value) not in (float, int) or not math.isfinite(value) or value <= 0:
                raise ValueError("worker and lease timeouts must be positive")
        if (type(affinity_grace_seconds) not in (int, float) or not math.isfinite(affinity_grace_seconds)
                or affinity_grace_seconds < 0):
            raise ValueError("affinity grace must be finite and nonnegative")
        self.affinity_grace_seconds = affinity_grace_seconds
        self.db = db
        self.backend = backend
        self.l1_timeout = configured_timeout(l1_timeout, "l1_timeout", 180)
        self.l2_timeout = configured_timeout(l2_timeout, "l2_timeout", 930)
        self.job_lease_ttl = job_lease_ttl
        self.build_lease_ttl = configured_timeout(None, "build_lease_ttl", 3600)
        self.authoritative_replicas = configured_timeout(authoritative_replicas, "authoritative_replicas", 1)
        if self.authoritative_replicas > 2:
            raise ValueError("authoritative_replicas must be 1 or 2")
        if lease_cooldown_seconds is None:
            lease_cooldown_seconds = float(os.getenv("PROOFMESH_LEASE_COOLDOWN_SECONDS", "0") or 0)
        if (type(lease_cooldown_seconds) not in (int, float) or not math.isfinite(lease_cooldown_seconds)
                or lease_cooldown_seconds < 0):
            raise ValueError("lease_cooldown_seconds must be finite and nonnegative")
        self.lease_cooldown_seconds = db.lease_cooldown_seconds = lease_cooldown_seconds
        for name, value in (("long_source_bytes", long_source_bytes), ("long_import_count", long_import_count)):
            if value is None:
                value = int(os.getenv("PROOFMESH_" + name.upper(), "0"))
            if type(value) is not int or value < 0:
                raise ValueError(f"{name} must be a nonnegative integer")
            setattr(self, name, value)
        self.worker_stale_seconds = worker_stale_seconds
        self.l2_image = "remote" if l2_enabled else None
        self._cond = db.verification_changed
        self._closed = False
        self.max_in_flight_jobs_per_member = configured_timeout(
            max_in_flight_jobs_per_member, "max_inflight_jobs_per_member", 4)
        self.admission_policy = admission_policy
        self.advanced_worker_overrides = {}
        self.certificates = CertificateQueue(self) if admission_policy else None
        if admission_policy:
            if backend != "lean":
                raise ValueError("verifier admission requires the Lean backend")
            self.policy()

    def policy(self):
        if not self.admission_policy:
            raise PermissionError("verifier admission is disabled")
        try:
            policy = AdmissionPolicy(self.admission_policy)
        except (OSError, ValueError) as exc:
            raise ValueError("verifier admission policy is invalid or unreadable") from exc
        if not policy.goldbach:
            return policy
        for pair, enabled in self.advanced_worker_overrides.items():
            member, _, worker = pair.partition(":")
            workers = policy.advanced.get(member, frozenset())
            policy.advanced[member] = workers | {worker} if enabled else workers - {worker}
        return policy

    def advanced_worker_status(self):
        try:
            policy = self.policy()
        except ValueError:
            return {}
        with self.db.transaction(write=False) as conn:
            rows = conn.execute("""SELECT w.worker_id,w.member_id,EXISTS(
                    SELECT 1 FROM verifier_admissions a WHERE a.worker_id=w.worker_id
                    AND a.member_id=w.member_id AND a.tier='advanced'
                    AND a.expires_at>? AND a.baseline_id=? AND a.image IN (SELECT value FROM json_each(?))
                ) AS admitted FROM verifier_workers w WHERE w.member_id IS NOT NULL AND w.backend='lean'""",
                                (time.time(), policy.baseline_id, json.dumps(sorted(policy.images))))
            return {row["worker_id"]: dict(member_id=row["member_id"], advanced_authorized=authorized,
                                            advanced_admitted=authorized and bool(row["admitted"]))
                    for row in rows
                    for authorized in [row["worker_id"] in policy.advanced.get(row["member_id"], ())]}

    def admit(self, member_id, worker_id, **evidence):
        worker_identity(worker_id, "lean")
        with self._cond, self.db.transaction() as conn:
            grant = self.policy().issue(conn, member_id=member_id, worker_id=worker_id, now=time.time(), **evidence)
            self._cond.notify_all()
        return grant

    def close(self):
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def pool_status(self, db=None):
        return pool_status(db or self.db, self.mode, self.backend, self.worker_stale_seconds)

    def module_pins(self, conn, allowed_imports):
        if self.backend != "lean":
            return {}
        return latest_pins(conn, allowed_imports)

    def module_source(self, ref):
        with self.db.transaction(write=False) as conn:
            return module_manifest(conn, ref)

    def _pin_audit_environment(self, conn, plan):
        refs, required, profile = plan
        if not required:
            return plan
        # Constrain the audit before dispatch, so a subsequent heartbeat or a different
        # quorum member cannot silently substitute another build with the same name.
        candidates = matching_workers(conn, backend=self.backend, kind="AXIOMS", required=json.dumps(required),
                                      requester=None, now=time.time(), stale_seconds=self.worker_stale_seconds,
                                      policy=None, profile=profile)
        for worker in candidates:
            inventory = conn.execute("""SELECT json_extract(capabilities,'$.module_builds')
                                        FROM verifier_workers WHERE worker_id=?""", (worker["worker_id"],)).fetchone()[0]
            builds = dict(ref.split("@") for ref in json.loads(inventory or "[]"))
            if all(item.partition("@")[0] in builds for item in required):
                pinned = [item if "@" in item else f"{item}@{builds[item]}" for item in required]
                return refs, pinned, profile
        raise ValueError("no compatible audit worker reports the required static extension build identities")

    def publish_module(self, task_id, *, toolchain, mathlib_rev=None):
        if self.backend != "lean":
            raise ValueError("publishing overlay modules requires a remote Lean verifier")
        profile = overlay_profile(toolchain, mathlib_rev)
        if profile is None:
            raise ValueError("expected a Lean toolchain and optional Mathlib commit SHA")
        with self.db.transaction(write=False) as conn:
            task = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None:
                raise KeyError(task_id)
            if (task["backend"] != "lean" or task["status"] not in ("MERGED", "PREFLIGHT_PASSED")
                    or not task["merged_source"] or len(task["module_name"]) > 180):
                raise ValueError("expected a merged Lean task with a publishable module name")
            source, name = task["merged_source"], task["module_name"]
            allowed = json.loads(task["allowed_imports"])
            _, guard, errors = prepare_source(source, None, False, name, allowed, False, name)
            if errors:
                raise ValueError("overlay source failed the static verifier")
            imports = extension_imports(guard.imports)
            pins = json.loads(task["overlay_pins"] or "{}")
            plan = self._pin_audit_environment(conn, overlay_plan(conn, imports, pins, profile))
        if any(dependency.partition("@")[0] == name for dependency in plan[0]):
            raise ValueError("an overlay module cannot transitively import itself")
        result = self._check(source, None, False, name, allowed, False, name, overlay=plan)
        if not result.ok or not result.compiler_checked:
            raise ValueError("overlay axiom audit failed: " + result.lean_error_digest)
        with self.db.transaction() as conn:
            current = conn.execute("SELECT status,merged_source,merge_version FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if (current is None or current["status"] not in ("MERGED", "PREFLIGHT_PASSED")
                    or current["merged_source"] != source or current["merge_version"] != task["merge_version"]):
                raise ValueError("merged source changed during overlay audit")
            static_builds = dict(item.split("@") for item in plan[1]) or []
            digest = version_hash(name, sha256(source.encode("utf-8")), toolchain, mathlib_rev, plan[0], static_builds)
            ref = f"{name}@{digest}"
            dependencies = json.dumps(plan[0])
            static = json.dumps(static_builds, sort_keys=True)
            row = conn.execute("""SELECT toolchain,mathlib_rev,dependencies,static_imports
                                  FROM verifier_modules WHERE module_name=? AND version_sha256=?""",
                               (name, digest)).fetchone()
            if row is None:
                conn.execute("""INSERT INTO verifier_modules(module_name,version_sha256,source,toolchain,mathlib_rev,
                                dependencies,static_imports) VALUES(?,?,?,?,?,?,?)""",
                             (name, digest, source, toolchain, mathlib_rev, dependencies, static))
            elif tuple(row) != (toolchain, mathlib_rev, dependencies, static):
                raise FileExistsError("overlay content already registered with different build dependencies")
        return dict(module_ref=ref, toolchain=toolchain, mathlib_rev=mathlib_rev, dependencies=plan[0])

    def template_environment_error(self, conn, imports):
        required = extension_imports(imports)
        profile = None
        try:
            if self.backend == "lean" and required:
                pins = _overlay_pins.get()
                _, required, profile = overlay_plan(conn, required, latest_pins(conn, required) if pins is None else pins)
        except ValueError as exc:
            return str(exc)
        if not self._closed and any(matching_workers(
                conn, backend=self.backend, kind="L1", required=json.dumps(required), requester=None,
                now=time.time(), stale_seconds=self.worker_stale_seconds, policy=None, profile=profile)):
            return None
        if (required and self.admission_policy and not self._closed
                and self._build_candidate(conn, self.policy(), "L1", required, time.time(), profile=profile)):
            return None
        suffix = " for required imports: " + ", ".join(required) if required else ""
        return "No compatible online authoritative L1 verifier" + suffix

    def verify_template(self, source, signature, *, target_module, allowed_imports):
        return self._check(source, signature, True, target_module, allowed_imports, l2=False, template=True)

    def _check(self, source, signature, allow_sorry, target_module, allowed_imports, l2, audit_target=None,
               template=False, overlay=None):
        kind = "L2" if l2 else ("AXIOMS" if audit_target and signature is None else "L1")
        backend = "docker" if l2 else self.backend
        allowed_imports = sorted(allowed_imports or ())
        source, guard, errors = prepare_source(source, signature, allow_sorry, target_module, allowed_imports,
                                              l2, target_module if l2 else audit_target)
        if errors:
            return VerifyResult(False, guard.ok, errors, " ".join(" ".join(errors).split())[:300], "",
                                0, None, backend, False, "\n".join(errors)[:4096])
        if l2 and not self.l2_image:
            return VerifyResult.failure(backend, "remote L2 is disabled")
        imports = extension_imports(guard.imports)
        timeout = self.l2_timeout if l2 else self.l1_timeout
        job_id = uuid.uuid4().hex
        requester, member = _requester.get()
        draft = allow_sorry and kind == "L1" and not template
        replicas = self.authoritative_replicas if not draft and not template else 1
        budget = timeout * replicas
        environment = self.policy() if self.admission_policy else None
        policy = environment if draft and member else None
        if replicas > 1 and self.backend == "lean" and environment is None:
            return VerifyResult.failure(backend, "replica checks require a configured admission baseline")
        baseline_id = environment.baseline_id if environment and (policy or replicas > 1) else None
        with self._cond:
            if self._closed:
                return VerifyResult.failure(backend, "remote verifier closed")
            with self.db.transaction() as conn:
                requester = requester if draft else None
                tier = "DRAFT" if draft else "AUTHORITATIVE"
                now = time.time()
                pins = _overlay_pins.get()
                if overlay is not None:
                    refs, imports, profile = overlay
                elif self.backend == "lean" and imports:
                    if pins is None:
                        pins = latest_pins(conn, imports)
                    try:
                        refs, imports, profile = overlay_plan(conn, imports, pins)
                    except ValueError as exc:
                        return VerifyResult.failure(backend, str(exc))
                else:
                    refs, profile = [], None
                required = json.dumps(imports)
                prefix = member + "~" if member is not None else None
                existing = None
                if prefix and environment:
                    existing = conn.execute("""SELECT job_id,expires_at,blocked_on FROM verification_jobs
                        WHERE instr(job_id,?)=1 AND status IN ('QUEUED','CLAIMED') AND blocked_on!='[]'
                        AND source=? AND kind=? AND backend=? AND expected_signature IS ? AND target_module IS ?
                        AND allowed_imports=? AND required_imports=? AND audit_target IS ? AND priority=?
                        AND trust_tier=? AND allow_sorry=? AND preferred_member_id IS ?
                        AND overlay_modules=? AND overlay_profile IS ? AND required_replicas=? AND baseline_id=? ORDER BY created_at LIMIT 1""",
                        (prefix, source, kind, self.backend, signature, target_module, json.dumps(allowed_imports),
                         required, audit_target, _priority.get(), tier, allow_sorry, requester, json.dumps(refs), profile, replicas,
                         environment.baseline_id)).fetchone()
                if existing:
                    job_id, expires_at, blocked = existing
                    builds = json.loads(blocked)
                    budget = max(0, expires_at - JOB_RECLAIM_GRACE - now)
                else:
                    if member is not None:
                        # A URL-safe namespace keeps ownership durable without changing worker affinity.
                        active = conn.execute("""SELECT count(*) FROM verification_jobs
                            WHERE status IN ('QUEUED','CLAIMED') AND (instr(job_id, ?)=1 OR preferred_member_id=?)""",
                            (prefix, member)).fetchone()[0]
                        if active >= self.max_in_flight_jobs_per_member:
                            raise JobAdmissionRejected("in-flight verification job limit reached for member")
                        job_id = prefix + job_id
                    affinity_until = now if requester is not None else None
                    match = dict(backend=self.backend, kind=kind, requester=requester, now=now,
                                 stale_seconds=self.worker_stale_seconds)
                    builds = []
                    if (imports or profile is not None) and not any(matching_workers(
                            conn, required=required, policy=policy, profile=profile, **match)):
                        builds = self.queue_module_builds(conn, environment, kind, imports, now, profile=profile)
                        if not builds:
                            message = (self.template_environment_error(conn, guard.imports) if template else None)
                            result = VerifyResult.failure(backend, message or "No online verifier supports required imports: "
                                                        + ", ".join([*imports, *refs])
                                                        + (f" (overlay toolchain and Mathlib revision {profile})" if profile else ""))
                            result.environment_unavailable = True
                            return result
                        budget += self.build_lease_ttl
                        baseline_id = environment.baseline_id
                    elif template and (error := self.template_environment_error(conn, guard.imports)):
                        return VerifyResult.failure(backend, error)
                    if (requester is not None and self.affinity_grace_seconds > 0
                            and available_own_worker(conn, required=required if imports else None, profile=profile, **match)):
                        affinity_until = now + self.affinity_grace_seconds
                    job_class = job_class_for(kind, source, guard.imports, long_source_bytes=self.long_source_bytes,
                                              long_import_count=self.long_import_count)
                    conn.execute("""INSERT INTO verification_jobs(job_id,kind,job_class,backend,source,expected_signature,
                        allow_sorry,target_module,allowed_imports,required_imports,audit_target,priority,required_replicas,
                        created_at,preferred_member_id,affinity_until,trust_tier,expires_at,baseline_id,blocked_on,overlay_modules,overlay_profile,task_id)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (job_id, kind, job_class, self.backend, source, signature, allow_sorry, target_module,
                         json.dumps(allowed_imports), required, audit_target, _priority.get(), replicas, now, requester,
                         affinity_until, tier, now + budget + JOB_RECLAIM_GRACE,
                         baseline_id, json.dumps(builds), json.dumps(refs), profile, _verification_task.get()))
            deadline = time.monotonic() + budget
            self._cond.notify_all()
            while True:
                with self.db.transaction() as conn:
                    job = conn.execute("SELECT status,result_json,lease_expires_at FROM verification_jobs WHERE job_id=?",
                                       (job_id,)).fetchone()
                    if job["status"] in ("DONE", "FAILED", "EXPIRED"):
                        return VerifyResult(**json.loads(job["result_json"]))
                    if builds and job["status"] == "QUEUED":
                        failed = conn.execute("""SELECT module,diagnostic FROM module_build_jobs
                            WHERE build_key IN (SELECT value FROM json_each(?)) AND status='FAILED' LIMIT 1""",
                                              (json.dumps(builds),)).fetchone()
                        if failed:
                            result = VerifyResult.failure(backend, f"Module build failed for {failed[0]}: {failed[1]}")
                            conn.execute("""UPDATE verification_jobs SET status='FAILED',source='',completed_at=?,
                                result_json=? WHERE job_id=?""", (time.time(), json.dumps(asdict(result)), job_id))
                            return result
                    remaining = deadline - time.monotonic()
                    if self._closed or remaining <= 0:
                        msg = ("remote verifier closed" if self._closed else
                               "remote verification timed out (no verifier completed job in time)")
                        result = VerifyResult.failure(backend, msg)
                        conn.execute("""UPDATE verification_jobs SET status='EXPIRED', source='', completed_at=?, result_json=?
                                        WHERE job_id=?""", (time.time(), json.dumps(asdict(result)), job_id))
                        self._cond.notify_all()
                        return result
                if job["lease_expires_at"] is not None:
                    remaining = min(remaining, job["lease_expires_at"] - time.time())
                if remaining <= 0:
                    self.db.reclaim_expired_verification_jobs(cooldown_seconds=self.lease_cooldown_seconds)
                self._cond.wait(max(0.05, remaining))

    def record_heartbeat(self, worker_id, *, member_id=None, trusted: bool, backend, max_concurrency=1, active_jobs=0,
                         capabilities=None, worker_version="unknown"):
        if not isinstance(worker_version, str) or len(worker_version.encode()) > 40:
            raise ValueError("worker_version must be a string of at most 40 bytes")
        worker_version = worker_version.strip() or "unknown"
        if not worker_version.isprintable():
            raise ValueError("invalid worker_version")
        worker_identity(worker_id, backend)
        # The version is self-reported, so this only rejects values that cannot be a release at all.
        # A version above the Host's is accepted on purpose: nothing trusts a higher worker_version,
        # while rejecting it would strand canary workers during a rolling upgrade.
        if backend == "lean" and worker_version != "unknown" and parse_semver(worker_version) is None:
            raise ValueError("lean worker_version must be a release version such as 2.11.0")
        if (type(max_concurrency) is not int or type(active_jobs) is not int
                or not 1 <= max_concurrency < 2**63 or not 0 <= active_jobs <= max_concurrency
                or (capabilities is not None and not isinstance(capabilities, dict))):
            raise ValueError("invalid worker capacity or capabilities")
        capabilities = module_capabilities(capabilities)
        profiles = capabilities.get("overlay_profiles", {})
        if (not isinstance(profiles, dict) or not profiles.keys() <= set(KINDS)
                or any(not isinstance(profile, str) or len(profile) > 1024 for profile in profiles.values())):
            raise ValueError("invalid overlay profiles")
        cached = capabilities.get("cached_overlays", [])
        if (not isinstance(cached, list) or len(cached) > 256
                or any(not isinstance(ref, str) or len(ref) > 245 or not MODULE_REF.fullmatch(ref)
                       for ref in cached)):
            raise ValueError("invalid cached overlays")
        declared_classes = capabilities.get("classes")
        if declared_classes is not None and (not isinstance(declared_classes, list) or not declared_classes
                                             or any(c not in JOB_CLASSES for c in declared_classes)):
            raise ValueError("invalid verifier job classes")
        if "reserve_short_slot" in capabilities and type(capabilities["reserve_short_slot"]) is not bool:
            raise ValueError("reserve_short_slot must be boolean")
        batch = capabilities.pop("inventory_batch", None)
        if not trusted and not member_id:
            raise PermissionError("draft verifier requires a member identity")
        with self._cond, self.db.transaction() as conn:
            now = time.time()
            conn.execute("DELETE FROM verifier_inventory_parts WHERE expires_at<=?", (now,))
            if batch is not None and not _stage_inventory(conn, batch, capabilities, worker_id, member_id,
                                                          backend, trusted, now):
                return dict(ok=True, worker_id=worker_id, server_time=now, inventory_batch=batch["id"])
            _restore_unscanned_images(conn, capabilities, worker_id, member_id, backend)
            updated = conn.execute("""INSERT INTO verifier_workers(worker_id,member_id,backend,max_concurrency,
                active_jobs,capabilities,last_heartbeat_at,worker_version,trusted) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(worker_id)
                DO UPDATE SET trusted=excluded.trusted,backend=excluded.backend,max_concurrency=excluded.max_concurrency,
                active_jobs=excluded.active_jobs,capabilities=excluded.capabilities,worker_version=excluded.worker_version,
                last_heartbeat_at=excluded.last_heartbeat_at WHERE member_id IS excluded.member_id""",
                (worker_id, member_id, backend, max_concurrency, active_jobs, json.dumps(capabilities or {}), now, worker_version, trusted))
            if not updated.rowcount:
                raise ValueError("worker_id registered to another member")
            conn.execute("DELETE FROM verifier_inventory_parts WHERE worker_id=?", (worker_id,))
            self._cond.notify_all()
        return dict(ok=True, worker_id=worker_id, server_time=now, host_version=__version__,
                    update_available=is_newer_version(worker_version, __version__), target_tag=f"v{__version__}")

    def _build_candidate(self, conn, policy, kind, imports, now, *, profile=None):
        if policy is None:
            return None
        field = "l2_modules" if kind == "L2" else "modules"
        candidates = []
        for worker in conn.execute("""SELECT * FROM verifier_workers WHERE backend=? AND trusted=1
                AND last_heartbeat_at>=? AND COALESCE(cooldown_until,0)<=? ORDER BY worker_id""",
                                   (self.backend, now - self.worker_stale_seconds, now)):
            caps = json.loads(worker["capabilities"])
            image = caps.get(field + "_image")
            if (caps.get("build") is not True or caps.get("only_own") or image not in policy.images
                    or caps.get(field + "_baseline_id") != policy.baseline_id or field not in caps
                    or (profile is not None and caps.get("overlay_profiles", {}).get(kind) != profile)
                    or kind not in worker_kinds(self.backend, worker["worker_version"], caps.get("kinds"))
                    or "LONG" not in caps.get("classes", JOB_CLASSES)
                    or (caps.get("reserve_short_slot") and worker["max_concurrency"] < 2)):
                continue
            available = set(caps[field])
            built = set(caps.get(BUILD_FIELDS[field], ()))
            if any("@" in item and item.partition("@")[0] in available and item not in built for item in imports):
                continue
            missing = sorted({item.partition("@")[0] for item in imports} - available)
            if missing:
                candidates.append((len(missing), worker["worker_id"], image, missing))
        return min(candidates) if candidates else None

    def queue_module_builds(self, conn, policy, kind, imports, now, *, profile=None):
        candidate = self._build_candidate(conn, policy, kind, imports, now, profile=profile)
        if candidate is None:
            return []
        field = "l2_modules" if kind == "L2" else "modules"
        _, worker, image, missing = candidate
        keys = []
        for module in missing:
            key = module_build_key(self.backend, module, worker, image, policy.baseline_id, field)
            conn.execute("""INSERT INTO module_build_jobs(build_key,module,backend,assigned_worker,image,baseline_id,
                        inventory_field,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(build_key)
                        DO UPDATE SET status='QUEUED',attempts=0,updated_at=excluded.updated_at
                        WHERE module_build_jobs.status='DONE'""",
                         (key, module, self.backend, worker, image, policy.baseline_id, field, now, now))
            keys.append(key)
        return keys

    def _can_take_long(self, conn, worker_id, now):
        return conn.execute(f"""SELECT 1 FROM verifier_workers AS worker WHERE worker_id=:worker
            AND COALESCE(cooldown_until,0)<=:now AND {WORKER_HAS_SLOT.format(now=':now', reserve=LONG_RESERVE)}""",
                            dict(worker=worker_id, now=now)).fetchone() is not None

    def claim_module_build(self, worker_id, *, backend, member_id=None, trusted, wait_seconds=0):
        worker_identity(worker_id, backend)
        if not trusted:
            raise PermissionError("trusted module builder required")
        if type(wait_seconds) not in (float, int) or not 0 <= wait_seconds <= 30:
            raise ValueError("invalid build claim wait")
        deadline = time.monotonic() + wait_seconds
        with self._cond:
            while not self._closed:
                self.db.reclaim_expired_module_builds()
                build = self._claim_build_once(worker_id, member_id, backend)
                remaining = deadline - time.monotonic()
                if build["build"] or remaining <= 0:
                    return build
                self._cond.wait(min(remaining, self.build_lease_ttl))
        return {"build": None}

    def _claim_build_once(self, worker_id, member_id, backend):
        with self.db.transaction() as conn:
            now = time.time()
            worker = conn.execute("""SELECT capabilities FROM verifier_workers WHERE worker_id=? AND trusted=1
                                 AND member_id IS ? AND backend=?""", (worker_id, member_id, backend)).fetchone()
            caps = json.loads(worker[0]) if worker else {}
            if caps.get("build") is not True or caps.get("only_own"):
                raise ValueError("worker did not declare module build support")
            if "LONG" not in caps.get("classes", JOB_CLASSES) or not self.admission_policy or not self._can_take_long(conn, worker_id, now):
                return {"build": None}
            policy = self.policy()
            row = conn.execute("""UPDATE module_build_jobs SET status='CLAIMED',worker_id=?,lease_epoch=lease_epoch+1,
                lease_expires_at=?,attempts=attempts+1,updated_at=? WHERE build_key=(SELECT build_key FROM
                module_build_jobs WHERE status='QUEUED' AND assigned_worker=? AND backend=? AND baseline_id=?
                AND image IN (SELECT value FROM json_each(?)) AND image=json_extract(?, '$.' || inventory_field || '_image')
                AND baseline_id=json_extract(?, '$.' || inventory_field || '_baseline_id')
                ORDER BY created_at,rowid LIMIT 1) RETURNING *""", (worker_id, now+self.build_lease_ttl, now, worker_id,
                backend, policy.baseline_id, json.dumps(sorted(policy.images)), worker[0], worker[0])).fetchone()
            if row:
                conn.execute("UPDATE verifier_workers SET active_jobs=MIN(max_concurrency,active_jobs+1) WHERE worker_id=?",
                             (worker_id,))
            return {"build": dict(row, lease_ttl=self.build_lease_ttl) if row else None}

    def _active_build(self, conn, build_key, worker_id, epoch, member, trusted, now):
        if not trusted:
            raise PermissionError("trusted module builder required")
        row = conn.execute("""SELECT b.*,w.capabilities FROM module_build_jobs b JOIN verifier_workers w
            ON b.worker_id=w.worker_id WHERE b.build_key=? AND b.status='CLAIMED' AND b.worker_id=?
            AND b.lease_epoch=? AND b.lease_expires_at>? AND w.trusted=1 AND w.member_id IS ?""",
                           (build_key, worker_id, epoch, now, member)).fetchone()
        if row is None:
            raise LeaseConflict("active module build lease required")
        policy = self.policy()
        if row["baseline_id"] != policy.baseline_id or row["image"] not in policy.images:
            raise PermissionError("module build baseline is no longer approved")
        return row

    def heartbeat_module_build(self, build_key, *, worker_id, lease_epoch, member_id=None, trusted):
        with self.db.transaction() as conn:
            now = time.time()
            self._active_build(conn, build_key, worker_id, lease_epoch, member_id, trusted, now)
            conn.execute("UPDATE module_build_jobs SET lease_expires_at=? WHERE build_key=?",
                         (now + self.build_lease_ttl, build_key))
        return {"ok": True}

    def complete_module_build(self, build_key, *, worker_id, lease_epoch, ok, diagnostic="", member_id=None, trusted):
        if type(ok) is not bool or not isinstance(diagnostic, str) or len(diagnostic.encode()) > 8192:
            raise ValueError("invalid module build result")
        with self._cond, self.db.transaction() as conn:
            now = time.time()
            row = self._active_build(conn, build_key, worker_id, lease_epoch, member_id, trusted, now)
            if ok:
                caps = json.loads(row["capabilities"])
                field = row["inventory_field"]
                if (row["module"] not in caps.get(field, ()) or row["image"] != caps.get(field + "_image")
                        or row["baseline_id"] != caps.get(field + "_baseline_id")):
                    ok, diagnostic = False, "updated baseline inventory does not contain the built module"
            if ok:
                # One by-name build can serve multiple waiting jobs with different pins.
                builds = set(caps.get(BUILD_FIELDS[field], ()))
                for job in conn.execute("""SELECT job_id,required_imports,kind FROM verification_jobs
                        WHERE status='QUEUED' AND ? IN (SELECT value FROM json_each(blocked_on))""", (build_key,)):
                    required = json.loads(job["required_imports"])
                    if any(ref.startswith(row["module"] + "@") and ref not in builds for ref in required):
                        backend = "docker" if job["kind"] == "L2" else self.backend
                        result = VerifyResult.failure(backend, f"Built {row['module']} differs from its audited static build")
                        conn.execute("""UPDATE verification_jobs SET status='FAILED',source='',completed_at=?,result_json=?
                                        WHERE job_id=?""", (now, json.dumps(asdict(result)), job["job_id"]))
            status = "DONE" if ok else ("QUEUED" if row["attempts"] < 3 else "FAILED")
            conn.execute("""UPDATE module_build_jobs SET status=?,worker_id=NULL,lease_expires_at=NULL,
                diagnostic=?,updated_at=? WHERE build_key=?""", (status, diagnostic[:4096], now, build_key))
            self._cond.notify_all()
        return {"ok": True}

    def claim_job(self, worker_id, *, member_id=None, trusted: bool, backend, kinds=BASE_KINDS, wait_seconds=0,
                  only_own=False, session=None, claim_id=None, stop_waiting=None, classes=None):
        worker_identity(worker_id, backend)
        kinds, classes = claim_filters(kinds, classes)
        if type(wait_seconds) not in (float, int) or not 0 <= wait_seconds <= 30:
            raise ValueError("wait_seconds must be between 0 and 30")
        if type(only_own) is not bool:
            raise ValueError("only_own must be boolean")
        if claim_id is not None and (not isinstance(claim_id, str) or not 1 <= len(claim_id) <= 128
                                     or not claim_id.isprintable()):
            raise ValueError("claim_id must be a printable string of at most 128 characters")
        only_own = only_own or (not trusted and session is None)
        if session is not None and backend != "lean":
            raise ValueError("admitted workers use the Lean backend")
        if only_own and not member_id:
            raise ValueError("only_own requires a member-scoped token")
        requested_kinds = kinds
        deadline = time.monotonic() + wait_seconds
        with self._cond:
            with self.db.transaction() as conn:
                if session is not None:
                    self.policy().authorize(conn, session, member_id, worker_id, time.time(), claiming=True)
                touched = conn.execute("""INSERT INTO verifier_workers(worker_id,member_id,backend,last_heartbeat_at,trusted)
                    VALUES(?,?,?,?,?) ON CONFLICT(worker_id) DO UPDATE SET last_heartbeat_at=excluded.last_heartbeat_at,
                    trusted=excluded.trusted,backend=excluded.backend,
                    capabilities=CASE WHEN verifier_workers.backend=excluded.backend THEN verifier_workers.capabilities
                                      ELSE '{}' END,
                    worker_version=CASE WHEN verifier_workers.backend=excluded.backend THEN verifier_workers.worker_version
                                        ELSE 'unknown' END
                    WHERE member_id IS excluded.member_id RETURNING worker_id""",
                    (worker_id, member_id, backend, time.time(), trusted))
                if touched.fetchone() is None:
                    raise ValueError("worker_id registered to another member")
                self._claim_capabilities(conn, worker_id, backend, requested_kinds)
            while not self._closed:
                self.db.reclaim_expired_verification_jobs(cooldown_seconds=self.lease_cooldown_seconds)
                with self.db.transaction() as conn:
                    now = time.time()
                    cooldown = conn.execute("SELECT cooldown_until FROM verifier_workers WHERE worker_id=?",
                                            (worker_id,)).fetchone()
                    if cooldown is not None and cooldown["cooldown_until"] and cooldown["cooldown_until"] > now:
                        return {"job": None, "cooldown_until": cooldown["cooldown_until"]}
                    grant = (self.policy().authorize(conn, session, member_id, worker_id, now, claiming=True)
                             if session is not None else None)
                    kinds, heartbeat_own, heartbeat_trusted = self._claim_capabilities(conn, worker_id, backend, requested_kinds)
                    effective_classes = [c for c in classes if c in self._declared_classes(conn, worker_id)]
                    if not effective_classes:
                        return {"job": None}
                    personal = only_own or heartbeat_own or (grant is None and not heartbeat_trusted)
                    if personal and not member_id:
                        raise ValueError("only_own requires a member-scoped token")
                    if claim_id is not None:
                        previous = conn.execute("""SELECT * FROM verification_jobs
                            WHERE worker_id=? AND claim_id=? AND status='CLAIMED'""",
                                                (worker_id, claim_id)).fetchone()
                        if previous is not None:
                            self._active_job(conn, previous["job_id"], worker_id, previous["lease_epoch"],
                                              member_id, now, trusted, session)
                            if (previous["backend"] != backend or previous["kind"] not in kinds or previous["job_class"] not in effective_classes or
                                (personal and (previous["trust_tier"] != "DRAFT" or
                                               previous["preferred_member_id"] != member_id))):
                                raise LeaseConflict("claim request changed")
                            conn.execute("UPDATE verification_jobs SET lease_expires_at=? WHERE job_id=?",
                                         (now + self.job_lease_ttl, previous["job_id"]))
                            return self._claim_response(previous, now)
                    current_policy = self.policy() if self.admission_policy else None
                    query, params = eligible_jobs(worker_id, member_id, backend, kinds, effective_classes, now, personal,
                                                  grant['baseline_id'] if grant else None, current_policy)
                    job = conn.execute(f"""UPDATE verification_jobs SET status='CLAIMED',worker_id=?,worker_member_id=?,worker_admission=?,claim_id=?,
                        started_at=?,lease_expires_at=?,attempts=attempts+1,lease_epoch=lease_epoch+1,
                        first_claimed_at=COALESCE(first_claimed_at,?) WHERE job_id=(SELECT job_id {query} LIMIT 1) RETURNING *""",
                        (worker_id, member_id, grant['token_hash'] if grant else None, claim_id, now, now+self.job_lease_ttl, now,
                         *params)).fetchone()
                    if job:
                        previous = conn.execute("""SELECT finished_at,expired FROM verification_attempts
                            WHERE job_id=? ORDER BY epoch DESC LIMIT 1""", (job["job_id"],)).fetchone()
                        ready_at = previous[0] if previous and previous[0] else job["created_at"]
                        conn.execute("""INSERT INTO verification_attempts(job_id,epoch,worker_id,member_id,wait_seconds,retry)
                            VALUES(?,?,?,?,?,?)""", (job["job_id"], job["lease_epoch"], worker_id, member_id,
                                                    max(0, now-ready_at), previous[1] if previous else 0))
                        conn.execute("""UPDATE verifier_workers SET active_jobs=MIN(max_concurrency,active_jobs+1)
                                        WHERE worker_id=?""", (worker_id,))
                        self._cond.notify_all()
                        return self._claim_response(job, now)
                    expiry = conn.execute("""SELECT MIN(lease_expires_at) FROM verification_jobs
                                             WHERE status='CLAIMED'""").fetchone()[0]
                    affinity = None
                    if wait_seconds and not personal:
                        slots = ",".join("?" for _ in kinds)
                        subset = worker_supports_imports("kind", "required_imports")
                        affinity = conn.execute(f"""SELECT MIN(affinity_until) FROM verification_jobs
                            WHERE status='QUEUED' AND backend=? AND kind IN ({slots}) AND affinity_until>?
                            AND EXISTS(SELECT 1 FROM verifier_workers AS worker WHERE worker.worker_id=? AND {subset}
                                       AND {worker_supports_profile('kind', 'overlay_profile')})""", (backend, *kinds, now, worker_id)).fetchone()[0]
                remaining = deadline - time.monotonic()
                if remaining <= 0 or (stop_waiting is not None and stop_waiting()):
                    break
                for wake_at in (expiry, affinity):
                    if wake_at is not None:
                        remaining = min(remaining, wake_at - time.time())
                self._cond.wait(max(0.05, remaining))
        return {"job": None}

    @staticmethod
    def _declared_classes(conn, worker_id):
        """Class lanes declared by the worker heartbeat; legacy workers accept every lane."""
        row = conn.execute("SELECT capabilities FROM verifier_workers WHERE worker_id=?", (worker_id,)).fetchone()
        if row is None:
            return frozenset(JOB_CLASSES)
        declared = json.loads(row["capabilities"] or "{}").get("classes")
        if not isinstance(declared, list):
            return frozenset(JOB_CLASSES)
        return frozenset(c for c in declared if c in JOB_CLASSES)

    @staticmethod
    def _claim_capabilities(conn, worker_id, backend, requested):
        worker = conn.execute(f"""SELECT backend, worker_version, trusted, {DECLARED_KINDS},
            json_type(capabilities,'$.only_own')='true' AS only_own FROM verifier_workers WHERE worker_id=?""",
                              (worker_id,)).fetchone()
        declared = json.loads(worker["kinds"] or "null")
        if not any(kind in (declared if isinstance(declared, list) else BASE_KINDS) for kind in requested):
            raise ValueError("worker has not registered support for the requested job kinds")
        kinds = [kind for kind in requested if kind in worker_kinds(backend, worker["worker_version"], declared)
                 and worker["backend"] == backend]
        if not kinds:
            raise ValueError("Lean L1 requires a heartbeat from a v2.10.0 or newer worker")
        return kinds, worker["only_own"], worker["trusted"]

    def _claim_response(self, job, now):
        claimed = dict(job)
        for field in ("worker_admission", "completion_digest", "replicas", "replica_members", "task_id"):
            claimed.pop(field)
        claimed.update(allowed_imports=json.loads(job["allowed_imports"]),
                       required_imports=json.loads(job["required_imports"]),
                       overlay_modules=json.loads(job["overlay_modules"]),
                       allow_sorry=bool(job["allow_sorry"]), lease_ttl=self.job_lease_ttl,
                       lease_expires_at=now + self.job_lease_ttl)
        if job["expires_at"] is not None:
            claimed["remaining_seconds"] = max(0, job["expires_at"] - JOB_RECLAIM_GRACE - now)
        return {"job": claimed}

    def _active_job(self, conn, job_id, worker_id, lease_epoch, member_id, now, trusted, session, *, allow_done=False):
        if type(lease_epoch) is not int or lease_epoch < 0 or not isinstance(worker_id, str):
            raise ValueError("invalid lease epoch or worker_id")
        job = conn.execute("""SELECT status,lease_expires_at,lease_epoch,worker_id,worker_member_id,kind,backend,
                              trust_tier,preferred_member_id,started_at,worker_admission,baseline_id,expires_at,created_at,
                              required_replicas,replicas,replica_members,completion_digest,blocked_on
                              FROM verification_jobs WHERE job_id=?""", (job_id,)).fetchone()
        if job is None:
            raise KeyError(job_id)
        if session is not None or job["worker_admission"] is not None:
            grant = self.policy().authorize(conn, session, member_id, worker_id, now)
            if (job["trust_tier"] != "DRAFT" or job["worker_admission"] != grant["token_hash"]
                    or job["baseline_id"] != grant["baseline_id"]):
                raise PermissionError("verifier admission does not cover this job")
        elif not trusted and (not member_id or job["trust_tier"] != "DRAFT" or job["preferred_member_id"] != member_id):
            raise PermissionError("draft verifier may only access its member’s draft jobs")
        valid = (job["status"] == "CLAIMED" and job["lease_expires_at"] > now) or (allow_done and job["status"] == "DONE")
        if (not valid or job["lease_epoch"] != lease_epoch
                or job["worker_id"] != worker_id or job["worker_member_id"] != member_id):
            raise LeaseConflict("active job lease required")
        if job["backend"] == "lean" and (job["required_replicas"] > 1 or job["blocked_on"] != "[]"):
            policy = self.policy()
            caps = json.loads(conn.execute("SELECT capabilities FROM verifier_workers WHERE worker_id=?", (worker_id,)).fetchone()[0])
            field = "l2_modules" if job["kind"] == "L2" else "modules"
            if (job["baseline_id"] != policy.baseline_id or caps.get(field + "_image") not in policy.images
                    or caps.get(field + "_baseline_id") != policy.baseline_id):
                raise PermissionError("worker no longer matches this job's baseline")
        return job

    def heartbeat_job(self, job_id, worker_id, lease_epoch, *, member_id=None, trusted: bool, session=None):
        with self.db.transaction() as conn:
            now = time.time()
            self._active_job(conn, job_id, worker_id, lease_epoch, member_id, now, trusted, session)
            expiry = now + self.job_lease_ttl
            conn.execute("UPDATE verification_jobs SET lease_expires_at=? WHERE job_id=?", (expiry, job_id))
        return dict(ok=True, lease_expires_at=expiry)

    def complete_job(self, job_id, worker_id, lease_epoch, result_payload, *, artifact_sha256=None, member_id=None, trusted: bool, session=None):
        with self._cond, self.db.transaction() as conn:
            now = time.time()
            payload = result_payload if artifact_sha256 is None else [result_payload, artifact_sha256]
            digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
            if trusted and session is None and member_id:
                receipt = conn.execute("""SELECT a.completion_digest FROM verification_attempts a
                    JOIN verification_jobs j USING(job_id) WHERE j.required_replicas>1 AND a.job_id=? AND a.epoch=?
                    AND a.worker_id=? AND a.member_id=?""", (job_id, lease_epoch, worker_id, member_id)).fetchone()
                if receipt and receipt[0]:
                    if receipt[0] != digest:
                        raise LeaseConflict("completed replica result differs")
                    return {"ok": True}
            job = self._active_job(conn, job_id, worker_id, lease_epoch, member_id, now, trusted, session, allow_done=True)
            if job["status"] == "DONE":
                if job["completion_digest"] != digest:
                    raise LeaseConflict("completed job result differs")
                return {"ok": True}
            result = validated_result(result_payload)
            backend = "docker" if job["kind"] == "L2" else job["backend"]
            if result.backend != backend or (result.ok and backend != "mock" and not result.compiler_checked):
                raise ValueError("result does not match requested compiler")
            # The Host's own claim-to-completion window bounds the reported compile time.
            ceiling = max(self.l1_timeout, self.l2_timeout) * 1000
            if job["expires_at"] is not None:
                ceiling = max(0, round(job["expires_at"] - job["created_at"] - JOB_RECLAIM_GRACE)) * 1000
            if job["started_at"] is not None:
                ceiling = min(ceiling, int((now - job["started_at"]) * 1000))
            result.duration_ms = max(0, min(result.duration_ms, ceiling, 2**63 - 1))
            conn.execute("""UPDATE verification_attempts SET finished_at=?,completion_digest=?
                WHERE job_id=? AND epoch=?""", (now, digest, job_id, lease_epoch))
            required = job["required_replicas"]
            if required > 1:
                replicas = json.loads(job["replicas"] or "[]")
                members = json.loads(job["replica_members"] or "[]")
                contributor = job["worker_member_id"] or member_id or ""
                if not contributor:
                    raise ValueError("replica jobs require a member identity")
                if contributor in members:
                    raise ValueError("worker already contributed a replica")
                if artifact_sha256 is not None and (not isinstance(artifact_sha256, str) or not SHA256.fullmatch(artifact_sha256)):
                    raise ValueError("invalid replica artifact hash")
                replicas.append(dict(asdict(result), artifact_sha256=artifact_sha256))
                members.append(contributor)
                conn.execute("""UPDATE verifier_workers SET jobs_completed=jobs_completed+?,jobs_failed=jobs_failed+?,
                             total_compile_ms=total_compile_ms+?,last_heartbeat_at=?,
                             expired_leases=0,cooldown_until=NULL WHERE worker_id=?""",
                             (int(result.ok), int(not result.ok), result.duration_ms, now, worker_id))
                if len(replicas) < required:
                    conn.execute("""UPDATE verification_jobs SET status='QUEUED',worker_id=NULL,worker_member_id=NULL,
                        worker_admission=NULL,lease_expires_at=NULL,affinity_until=NULL,started_at=NULL,
                        replicas=?,replica_members=? WHERE job_id=?""",
                        (json.dumps(replicas), json.dumps(members), job_id))
                    self._cond.notify_all()
                    return {"ok": True, "replica": len(replicas), "required": required}
                conn.execute("UPDATE verification_jobs SET replicas=?,replica_members=? WHERE job_id=?",
                             (json.dumps(replicas), json.dumps(members), job_id))
                verdicts = []
                for item in replicas:
                    artifact = item.pop("artifact_sha256", None)
                    verdicts.append((verdict_key(VerifyResult(**item)), artifact))
                if any(verdict != verdicts[0] for verdict in verdicts):
                    failure = VerifyResult.failure(
                        backend, "quorum mismatch between replicas: "
                                 + json.dumps([item["verifiable_fact"] for item in replicas], ensure_ascii=False)[:600])
                    conn.execute("""UPDATE verification_jobs SET status='FAILED',quorum_conflict=1,source='',completed_at=?,result_json=?
                                    WHERE job_id=?""", (now, json.dumps(asdict(failure)), job_id))
                    self._cond.notify_all()
                    return {"ok": True, "replica": len(replicas), "required": required}
                result = VerifyResult(**replicas[0])
            conn.execute("""UPDATE verification_jobs SET status='DONE',source='',completed_at=?,result_json=?,completion_digest=? WHERE job_id=?""",
                         (now, json.dumps(asdict(result)), digest, job_id))
            if required <= 1:
                conn.execute("""UPDATE verifier_workers SET jobs_completed=jobs_completed+?,jobs_failed=jobs_failed+?,
                             total_compile_ms=total_compile_ms+?,last_heartbeat_at=?,
                             expired_leases=0,cooldown_until=NULL WHERE worker_id=?""",
                             (int(result.ok), int(not result.ok), result.duration_ms, now, worker_id))
            self._cond.notify_all()
        return {"ok": True}
