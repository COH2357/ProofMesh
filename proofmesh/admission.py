"""Host policy and short-lived grants for admitted verifier instances."""

import hashlib
import json
import re
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from .updater import parse_semver


SHA256 = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
IMAGE = re.compile(r"[a-z0-9][a-z0-9./:_-]{0,254}@sha256:[a-f0-9]{64}")
TOOLCHAIN = re.compile(r"leanprover/lean4:v[0-9]+\.[0-9]+\.[0-9]+(?:-rc[0-9]+)?")
WORKER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
MEMBER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
BASELINE_FIELDS = {"lean_toolchain": TOOLCHAIN, "lake_manifest_sha256": SHA256}
PROJECT_REVISION = "project_revision"
PROBE_MODULE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*")
PROBES = ("mathlib", "grh", "community")


def validate_host_url(url, *, secure_for=None):
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
        raise ValueError("expected an HTTP(S) Host URL")
    if secure_for and parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError(f"{secure_for} requires an HTTPS Host or local loopback")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(baseline):
    return digest(json.dumps(baseline, sort_keys=True, separators=(",", ":")).encode())


def _names(value, pattern, name):
    if not isinstance(value, list) or any(not isinstance(item, str) or not pattern.fullmatch(item) for item in value):
        raise ValueError(f"invalid verifier policy {name}")
    return frozenset(value)


def parse_probes(value):
    if not isinstance(value, dict) or not value:
        raise ValueError("custom verifier probes must be a non-empty mapping of names to import lists")
    for name, imports in value.items():
        if name == "kproof" or not WORKER.fullmatch(name):
            raise ValueError("invalid custom verifier probe name")
        if not _names(imports, PROBE_MODULE, "probe imports"):
            raise ValueError("custom verifier probes require at least one import")
    return value


class AdmissionPolicy:
    def __init__(self, path):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if (not isinstance(data, dict) or data.keys() - {"baseline", "images", "revoked_images",
                                                        "advanced_workers", "session_seconds", "probes"}
                or not {"baseline", "images"} <= data.keys()):
            raise ValueError("verifier policy requires baseline and images")
        baseline = data["baseline"]
        self.goldbach = "probes" not in data
        fields = {**BASELINE_FIELDS, "goldbach_commit" if self.goldbach else PROJECT_REVISION: COMMIT}
        if (not isinstance(baseline, dict) or baseline.keys() != fields.keys()
                or any(not isinstance(baseline[key], str) or not pattern.fullmatch(baseline[key])
                       for key, pattern in fields.items())):
            raise ValueError("invalid verifier baseline")
        self.baseline = baseline
        self.probes = None if self.goldbach else parse_probes(data["probes"])
        self.baseline_id = fingerprint(baseline if self.goldbach else dict(baseline=baseline, probes=self.probes))
        self.revoked = frozenset(image.partition("@")[2] for image in
                                 _names(data.get("revoked_images", []), IMAGE, "revoked_images"))
        self.images = frozenset(image for image in _names(data["images"], IMAGE, "images")
                                if image.partition("@")[2] not in self.revoked)
        advanced = data.get("advanced_workers", {})
        if not isinstance(advanced, dict) or any(not MEMBER.fullmatch(member) for member in advanced):
            raise ValueError("invalid advanced verifier members")
        if advanced and not self.goldbach:
            raise ValueError("advanced_workers requires a Goldbach verifier policy")
        self.advanced = {member: _names(workers, WORKER, "advanced_workers") for member, workers in advanced.items()}
        self.ttl = data.get("session_seconds", 3600)
        if type(self.ttl) is not int or not 60 <= self.ttl <= 86400:
            raise ValueError("session_seconds must be between 60 and 86400")

    def describe(self, member_id, worker_id=None):
        allowed = self.advanced.get(member_id, ())
        description = dict(baseline=self.baseline, baseline_id=self.baseline_id, images=sorted(self.images),
                    advanced=worker_id in allowed if worker_id is not None else bool(allowed), session_seconds=self.ttl)
        if self.probes is not None:
            description["probes"] = self.probes
        return description

    def has_current_grant(self, conn, member_id, worker_id, now):
        grants = conn.execute("""SELECT image FROM verifier_admissions
            WHERE member_id=? AND worker_id=? AND baseline_id=? AND expires_at>?""",
                              (member_id, worker_id, self.baseline_id, now))
        return any(grant["image"] in self.images for grant in grants)

    def issue(self, conn, *, member_id, worker_id, tier, baseline_id, image, probes, now):
        if not member_id:
            raise PermissionError("admission requires a member-scoped verifier token")
        if tier not in ("shared", "advanced") or (tier == "advanced" and worker_id not in self.advanced.get(member_id, ())):
            raise PermissionError("verifier tier is not authorized")
        if baseline_id != self.baseline_id or not isinstance(image, str) or image not in self.images:
            raise PermissionError("verifier baseline or image is not approved")
        required = set(PROBES if self.goldbach else self.probes) | ({"kproof"} if tier == "advanced" else set())
        if not isinstance(probes, dict) or probes.keys() != required or any(value is not True for value in probes.values()):
            raise ValueError("required verifier probes did not pass")
        owner = conn.execute("SELECT member_id,backend,worker_version FROM verifier_workers WHERE worker_id=?",
                             (worker_id,)).fetchone()
        if (owner is None or owner["member_id"] != member_id or owner["backend"] != "lean"
                or (parse_semver(owner["worker_version"]) or ()) < (2, 10, 0)):
            raise PermissionError("Lean worker must register before admission")
        session = secrets.token_urlsafe(32)
        expires = now + self.ttl
        conn.execute("""DELETE FROM verifier_admissions WHERE expires_at<=? OR (
            member_id=? AND worker_id=? AND NOT EXISTS (
                SELECT 1 FROM verification_jobs WHERE status='CLAIMED' AND worker_admission=verifier_admissions.token_hash
            ) AND NOT EXISTS (
                SELECT 1 FROM certificate_jobs WHERE status='CLAIMED' AND worker_admission=verifier_admissions.token_hash
            ))""", (now, member_id, worker_id))
        conn.execute("""INSERT INTO verifier_admissions(token_hash,member_id,worker_id,tier,baseline_id,image,expires_at)
                        VALUES(?,?,?,?,?,?,?)""",
                     (digest(session.encode()), member_id, worker_id, tier, baseline_id, image, expires))
        return dict(session=session, expires_at=expires, server_time=now)

    def authorize(self, conn, session, member_id, worker_id, now, *, claiming=False, advanced=False):
        if not isinstance(session, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", session) or not member_id:
            raise PermissionError("invalid verifier admission session")
        key = digest(session.encode())
        row = conn.execute("""SELECT * FROM verifier_admissions
                             WHERE token_hash=? AND member_id=? AND worker_id=? AND expires_at>?""",
                           (key, member_id, worker_id, now)).fetchone()
        if (row is None or row["image"].partition("@")[2] in self.revoked
                or claiming and (row["baseline_id"] != self.baseline_id or row["image"] not in self.images)
                or advanced and (row["tier"] != "advanced" or worker_id not in self.advanced.get(member_id, ()))):
            raise PermissionError("verifier admission session is expired or unauthorized")
        return row
