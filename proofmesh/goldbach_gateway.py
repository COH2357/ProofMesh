"""Private, outbound Goldbach catalogue and submission gateway (one instance per Host)."""

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import build_opener

from .admission import digest, validate_host_url
from .cli import atomic_write, request_json
from .goldbach import KPROOF_MAGIC, MAX_KPROOF_BYTES
from .goldbach_host import GAP
from .import_gap import NoRedirect, public_gap
from .invites import clean_peer_text

UPSTREAM = "https://github.com/CGandGameEngineLearner/goldbach-proofs.git"
SITE = "https://www.movan.tech/goldbach"
API = "/api/admin/goldbach"
TERMINAL = {"accepted", "expired", "released", "error"}
# Public statements sometimes contain standalone licensing comments. Keep them in
# the merged Lean prelude while leaving the Host's closed-proposition guard intact.
BLOCK_COMMENT = re.compile(r"^[ \t]*/-(?:(?!/-|-/).)*-/[ \t]*(?=\r?$)", re.MULTILINE | re.DOTALL)
POLL = {"submitting", "submitted", "checking", "kernel_verified"}


class GatewayError(ValueError):
    """Safe diagnostic; never propagate CLI output containing leases or proofs."""


class DeskBusy(GatewayError):
    """The official desk has no account, fleet or network slot available."""


def command(cwd, args, env=None):
    env = dict(os.environ if env is None else env)
    env.pop("PROOFMESH_TOKEN", None)
    env.update(GIT_TERMINAL_PROMPT="0", GH_PROMPT_DISABLED="1")
    try:
        p = subprocess.run(args, cwd=cwd, env=env, capture_output=True, stdin=subprocess.DEVNULL,
                           text=True, encoding="utf-8", timeout=300, check=False)
    except subprocess.TimeoutExpired:
        raise GatewayError(f"{Path(args[0]).name} timed out") from None
    if p.returncode:
        refused = re.search(r"Desk (claim|submit|status) failed \(([45][0-9]{2})\): ([a-z_]{2,64})\b", p.stderr)
        if refused:
            if refused[1] == "claim" and refused[3] in {"handle_already_active", "fleet_active_limit", "network_active_limit"}:
                raise DeskBusy(f"Goldbach claim deferred ({refused[3]})")
            raise GatewayError(f"Goldbach {refused[1]} HTTP {refused[2]} ({refused[3]})")
        raise GatewayError(f"{Path(args[0]).name} {args[1]} failed (exit {p.returncode})")
    return p.stdout.strip()


def official(repo, args, env=None, *, certificate=None):
    try:
        launcher = ["tools/goldbach.py"]
        if certificate:
            launcher = [str(Path(__file__).with_name("goldbach_kproof_submit.py")), *map(str, certificate)]
        return command(repo, [sys.executable, "-I", *launcher, *args], env)
    except GatewayError as exc:
        if str(exc).startswith("Goldbach "):
            raise
        raise GatewayError(f"official {args[0]} failed") from exc


def account_env(repo, account):
    env = {**os.environ, "GH_HOST": "github.com"}
    who = ["gh", "api", "--hostname", "github.com", "user", "--jq", ".login"]
    # Even an already-active gh profile can change between the identity check and
    # the official CLI's claim. Bind the exact credential for the entire operation.
    injected = env.get("GH_TOKEN") or env.get("GITHUB_TOKEN")
    if injected:
        env["GH_TOKEN"] = injected
        try:
            if command(repo, who, env).casefold() == account.casefold():
                return env
        except GatewayError:
            pass
    env.pop("GH_TOKEN", None)
    env.pop("GITHUB_TOKEN", None)
    env["GH_TOKEN"] = command(repo, ["gh", "auth", "token", "--hostname", "github.com", "--user", account], env)
    if not env["GH_TOKEN"] or command(repo, who, env).casefold() != account.casefold():
        raise GatewayError("configured GitHub account is not authorized on this gateway")
    return env


def save(path, data):
    atomic_write(path, json.dumps(data, ensure_ascii=False))


def read(path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def contract(gap):
    statement = gap["statement"]
    comments = BLOCK_COMMENT.findall(statement)
    if comments:
        statement = BLOCK_COMMENT.sub(lambda m: "\n" * m[0].count("\n"), statement)
    payload = public_gap({**gap, "statement": statement})
    # The official template imports Mathlib in addition to the task's imports.
    payload["imports"] = sorted({"Mathlib", *payload["imports"]})
    if comments:
        payload["shared_prelude"] = "\n".join(comments)
    if (not GAP.fullmatch(payload["task_id"]) or len(payload["task_id"]) > 200 or
            gap["file"] != "lean/" + payload["module_name"].replace(".", "/") + ".lean"):
        raise GatewayError("invalid official task id or assigned file")
    return payload


def matches(snapshot, payload):
    # Legacy tasks may have omitted Mathlib. Their frozen imports are immutable.
    return snapshot.get("shared_prelude", "") == payload.get("shared_prelude", "") and all(
        snapshot.get(key) == value or (
            key == "imports" and snapshot.get(key) == [name for name in value if name != "Mathlib"]
        )
        for key, value in payload.items()
    )


def eligible_cut_depth(depth):
    return type(depth) is int and depth >= 2


def catalogue_gap(problem, item, registered, revision, cache):
    ident = item["id"]
    # A statement revision identifies the frozen contract, not a live claim verdict.
    needs_live_status = item.get("generated") is True and "claims_closed" not in item
    if not needs_live_status:
        if registered is not None:
            return registered
        cached = read(cache / ident, {})
        if (cached.get("catalogue_revision") == revision and cached.get("revision") == item["statement_sha256"]
                and cached["gap"].get("id") == ident and "depth" in cached["gap"]):
            return cached["gap"]

    prefix = "" if problem == "goldbach" else "/problems/" + problem
    try:
        with build_opener(NoRedirect).open(SITE + prefix + "/api/task?lemma=" + ident, timeout=30) as stream:
            gap = json.load(stream)
    except HTTPError as exc:
        raise GatewayError(f"official detail HTTP {exc.code}") from exc
    except (OSError, HTTPException) as exc:
        raise GatewayError("official detail unavailable") from exc
    if gap["id"] != ident:
        raise GatewayError("catalogue identity mismatch")
    gap["module"] = gap["file"].removeprefix("lean/").removesuffix(".lean").replace("/", ".")
    if registered is not None and contract(registered) != contract(gap):
        raise GatewayError("public detail differs from the published contract")
    save(cache / ident, {"gap": gap, "revision": item["statement_sha256"], "catalogue_revision": revision})
    return gap


def sync(args):
    """Sync generated cuts of depth two or more without acquiring a lease."""
    cache = args.state / "public-details"
    cache.mkdir(exist_ok=True)
    # Check admin access before creating tasks. A planner credential may create a task
    # but cannot operate the official gateway.
    request_json(args, API)
    existing = request_json(args, API + "/catalogue")
    existing_only = getattr(args, "existing_only", False)
    catalogue = {}
    skipped = 0
    desks = ["goldbach"]
    registries = {}
    for problem in desks:
        if not re.fullmatch(r"[a-z0-9-]+", problem):
            raise GatewayError("invalid desk slug")
        manifest = json.loads(official(args.repo, ["catalogue-status", "--problem", problem]))
        rev = manifest["catalogue_revision"]
        if not isinstance(rev, str) or not re.fullmatch(r"[a-f0-9]{40}", rev):
            raise GatewayError("missing published catalogue revision")
        if rev not in registries:
            try:
                command(args.repo, ["git", "cat-file", "-e", rev + "^{commit}"])
            except GatewayError:
                command(args.repo, ["git", "fetch", "--no-tags", UPSTREAM, rev])
            registries[rev] = {
                "goldbach": json.loads(command(args.repo, ["git", "show", rev + ":research/gaps.json"])),
                **json.loads(command(args.repo, ["git", "show", rev + ":research/problems.json"])),
            }
        if problem == "goldbach":
            desks.extend(p for p in registries[rev] if p != "goldbach")
        known = {g["id"]: g for g in registries[rev][problem]["gaps"]}
        for item in manifest["gaps"]:
            ident = item["id"]
            if existing_only and ident not in existing:
                continue
            if not GAP.fullmatch(ident) or len(ident) > 200:
                raise GatewayError("invalid catalogue ID")
            summary = existing.get(ident)
            generated = item.get("generated") is True
            if not generated and summary is None:
                continue
            try:
                gap = catalogue_gap(problem, item, known.get(ident), rev, cache)
                depth = item.get("depth", gap.get("depth"))
                admitted = generated and eligible_cut_depth(depth)
                if not admitted and summary is None:
                    continue
                payload = contract(gap)
                claims_closed = item.get("claims_closed", gap.get("claims_closed", False))
                inactive = bool(not admitted or item["proved"] or claims_closed or gap.get("answer_review"))
                if summary is None:
                    request_json(args, API + "/catalogue", {**payload, "catalogue_paused": inactive})
                snapshot = request_json(args, API + "/" + ident)
                if not matches(snapshot, payload):
                    raise GatewayError("frozen task differs from the catalogue")
                if summary is not None and summary["catalogue_paused"] != inactive:
                    request_json(args, API + "/catalogue/" + ident, {"catalogue_paused": inactive})
                if not admitted:
                    continue
                fields = ("id", "module", "file", "imports", "statement", "answer_review")
                cached_gap = {key: gap[key] for key in fields if key in gap}
                cached_gap["claims_closed"] = claims_closed
                cached_gap["depth"] = depth
                catalogue[ident] = dict(problem=problem, root=snapshot["root"], inactive=inactive, catalogue_revision=rev,
                                        revision=item["statement_sha256"], gap=cached_gap,
                                        claims_only_pause=bool(claims_closed and not item["proved"]
                                                               and not gap.get("answer_review")
                                                               and not gap.get("refutation") and not gap.get("resolved")))
            except HTTPError as exc:
                if exc.code not in (400, 404, 409, 422):
                    raise
                print(f"{ident}: import skipped (HTTP {exc.code})", file=sys.stderr)
                skipped += 1
            except GatewayError as exc:
                print(f"{ident}: import skipped ({exc})", file=sys.stderr)
                skipped += 1
            except (KeyError, ValueError) as exc:
                print(f"{ident}: import skipped ({type(exc).__name__})", file=sys.stderr)
                skipped += 1
    save(args.state / "catalogue.json", catalogue)
    print(f"Imported {len(catalogue)} tasks, skipped {skipped}.")
    return int(bool(skipped))


class Gateway:
    def __init__(self, args):
        self.args = args
        catalogue = read(args.state / "catalogue.json")
        if catalogue is None:
            raise GatewayError("run goldbach-gateway sync first")
        # Legacy catalogues predate the depth check. Existing submission receipts
        # can still be polled until sync confirms which tasks may acquire leases.
        self.catalogue = {key: entry for key, entry in catalogue.items()
                          if eligible_cut_depth(entry.get("gap", {}).get("depth"))}
        self.jobs = read(args.state / "jobs.json", {})
        for job in self.jobs.values():
            # Older journals overwrote the receipt version when skipping identical source.
            if job.get("diagnostic") == "证明与主站已拒绝的提交相同" and job["state"] == "rejected":
                job.update(skipped_version=job["version"], version=0,
                           diagnostic=f"合并版本 {job['version']} 源码相同，已跳过。原回执版本未记录")
            pending = job["resume_state"] if job["state"] == "blocked" else job["state"]
            if pending == "submitting" and job.get("previous_id") == job["submission_id"]:
                job["submission_id"] = ""

    def record(self, ident, **fields):
        self.jobs.setdefault(ident, {}).update(fields, updated=time.time())
        save(self.args.state / "jobs.json", self.jobs)

    def policy(self, ident=None, *, submit_format=None):
        path = API if ident is None else API + "/" + ident
        if submit_format is not None:
            path += "?submit_format=" + submit_format
        return request_json(self.args, path)

    def checkout_path(self, ident):
        attempt = self.jobs.get(ident, {}).get("attempt", 0)
        return self.args.state / (f"{ident}.{attempt}" if attempt else ident)

    def checkout(self, path):
        if not path.exists():
            with tempfile.TemporaryDirectory(dir=self.args.state) as temp:
                clone = Path(temp) / "checkout"
                command(self.args.state, ["git", "clone", "--reference-if-able", str(self.args.repo), "--dissociate",
                                          "--branch", "main", "--depth", "1", "--single-branch", UPSTREAM, str(clone)])
                clone.rename(path)
        return path

    @staticmethod
    def eligible(task, entry, account, *, registered=False):
        resume = registered and entry.get("claims_only_pause") and task.get("dispatch_enabled", True)
        return (task["backend"] == "lean" and task["mode"] != "disabled"
                and (resume or not (entry["inactive"] or task.get("catalogue_paused"))) and task["account"].lower() == account.lower()
                and task["root"] == entry["root"]
                and matches(task, contract(entry["gap"]))
                and bool(task["source"] or (task["mode"] == "on_progress" and task["progress"])))

    def reconcile(self, ident, job, repo, env):
        """Return the official state when an interrupted upload needs reconciliation."""
        status = json.loads(official(repo, ["status", "--json"], env))
        if (status.get("gap") != ident or status.get("kind") != "prove"
                or status.get("handle", "").lower() != job["account"].lower()):
            raise GatewayError("status identity mismatch")
        remote = status["state"]
        if job["state"] == "claimed":
            if remote == "working":
                self.record(ident, lease_checked_at=time.time())
                return remote
            if remote not in {"expired", "released"}:
                raise GatewayError("official lease has changed outside the gateway")
        if job["state"] in POLL - {"submitting"} and job["submission_id"] != status.get("submission_id"):
            raise GatewayError("status receipt differs from the registered submission")
        lease = read(repo / ".git/goldbach-lease.json", {})
        if job["state"] == "submitting":
            receipt = lease.get("requested", {})
            uploaded = (receipt.get("uploaded") and receipt.get("head") == job["head"]
                        and receipt.get("submission_id") == status.get("submission_id"))
            previous_rejection = (remote == "rejected" and job["previous_id"]
                                  and status.get("submission_id") == job["previous_id"])
            if remote == "working" or previous_rejection:
                # A local receipt may be newer than this status. A new remote ID also confirms registration.
                remote_id = status.get("submission_id")
                local_registration = receipt.get("head") == job["head"] and receipt.get("submission_id") != job["previous_id"]
                if (remote_id and remote_id != job["previous_id"]) or local_registration:
                    return False
                return remote
            if remote == "submitted" and not uploaded:
                if not status.get("submission_id") or status["submission_id"] == job["previous_id"]:
                    raise GatewayError("status has no new registered submission")
                return remote
        if remote not in TERMINAL | {"rejected", "submitted", "checking", "kernel_verified"}:
            raise GatewayError("unexpected official submission state")
        diagnostic = clean_peer_text(str(status.get("diagnostic") or status.get("release_reason") or ""))
        for secret in (lease.get("token"), self.args.token, env.get("GH_TOKEN"), env.get("GITHUB_TOKEN")):
            if secret:
                diagnostic = diagnostic.replace(secret, "[redacted]")
        self.record(ident, state=remote, diagnostic=diagnostic[:512], submission_id=status.get("submission_id") or job["submission_id"],
                    published_sha=status.get("published_sha") or "")
        return False

    def ensure_lease(self, ident, job, entry, repo, env):
        lease_file = repo / ".git/goldbach-lease.json"
        lease = read(lease_file)
        if not lease:
            if job["state"] != "claiming":
                raise GatewayError("bound checkout has no official lease")
            if not self.eligible(self.policy(ident), entry, job["account"]):
                return False
            official(repo, ["claim", ident, "--problem", entry["problem"]], env)
            lease = read(lease_file)
        if (not lease or lease["handle"].lower() != job["account"].lower() or lease.get("kind", "prove") != "prove"
                or lease.get("problem", "goldbach") != entry["problem"] or contract(lease["gap"]) != contract(entry["gap"])
                or command(repo, ["git", "branch", "--show-current"]) != lease["branch"]):
            raise GatewayError("official lease differs from the frozen task or account")
        if job["state"] == "claiming":
            self.record(ident, state="claimed", lease_checked_at=time.time())
        return True

    def submit(self, ident, job, task, entry, repo, env, *, registered=False):
        account = job["account"]
        submit_format = task.get("submit_format", "source")
        target = entry["gap"]["file"]
        path = repo / target
        if path.resolve() != path or not path.is_relative_to(repo):
            raise GatewayError("invalid proof destination")
        rejected_format = job.get("submit_format", "source")
        if job["state"] == "submitting":
            if (task["merge_version"] != job["version"] or command(repo, ["git", "rev-parse", "HEAD"]) != job["head"]
                    or path.read_bytes() != task["source"].encode()):
                raise GatewayError("pending submission version changed")
            model, harness = job["model"], job["harness"]
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(task["source"].encode())
            command(repo, ["git", "add", "--", target])
            commit = ["git", "-c", "user.name=" + account, "-c",
                      "user.email=" + account + "@users.noreply.github.com", "commit"]
            if command(repo, ["git", "diff", "--cached", "--name-only"]):
                command(repo, [*commit, "-m", "Prove " + ident, "--", target])
            credits = request_json(self.args, "/api/tasks/" + ident + "/credits")
            model, harness = credits["primary_model"], credits["primary_harness"]
            choices = re.search(r"--harness \{([^}]+)\}", official(repo, ["submit", "--help"], env))
            if choices and harness not in choices[1].split(","):
                harness = "other"
        head = command(repo, ["git", "rev-parse", "HEAD"])
        proof = None
        kproof_sha256 = None
        if submit_format == "kproof":
            bundle = request_json(self.args, "/api/tasks/" + ident + "/certificate?download=1")
            if (bundle["status"] != "READY" or bundle["merge_version"] != task["merge_version"]
                    or bundle["lean"] != task["source"] or bundle["module"] != task["module_name"]
                    or bundle["statement"] != task["frozen_statement"]):
                return
            proof = base64.b64decode(bundle["kproof"], validate=True)
            if (not len(KPROOF_MAGIC) < len(proof) <= MAX_KPROOF_BYTES or not proof.startswith(KPROOF_MAGIC)
                    or digest(proof) != bundle["kproof_sha256"]
                    or digest(task["source"].encode()) != bundle["source_sha256"]):
                raise GatewayError("KProof 与当前提交的源码或摘要不匹配")
            kproof_sha256 = bundle["kproof_sha256"]
            if registered and job.get("kproof_sha256") and job["kproof_sha256"] != kproof_sha256:
                return
        # Re-read authorization and the verified version after checkout and certificate preparation.
        same_attempt = job["state"] == "submitting" and submit_format == job.get("submit_format", "source")
        current = self.policy(ident, submit_format=submit_format) if registered else self.policy(ident)
        if (not self.eligible(current, entry, account, registered=registered) or current["merge_version"] != task["merge_version"]
                or current["source"] != task["source"] or current.get("submit_format", "source") != submit_format):
            return
        if job["state"] == "rejected":
            if (rejected_format == submit_format and job.get("kproof_sha256") == kproof_sha256 and (
                    current["merge_version"] == job["version"] or job["head"]
                    and not command(repo, ["git", "diff", "--name-only", job["head"], head, "--", target]))):
                contents = "源码和证书" if kproof_sha256 else "源码"
                self.record(ident, state="rejected", head=job["head"], submission_id=job["submission_id"],
                            version=job["version"], skipped_version=current["merge_version"],
                            submit_format=rejected_format, kproof_sha256=kproof_sha256,
                            diagnostic=f"合并版本 {current['merge_version']} 与主站已拒绝的{contents}相同，已跳过")
                return
            if head == job["head"]:
                # The official CLI returns the old receipt when the commit has not changed.
                command(repo, [*commit, "--allow-empty", "-m", f"Submit {ident} as {submit_format}"])
                head = command(repo, ["git", "rev-parse", "HEAD"])
        failures = job.get("failures", 0) if same_attempt else 0
        # Keep the last receipt for reconciliation until the desk issues one for this attempt.
        previous_id = job["submission_id"] or job.get("previous_id", "")
        previous_version = job["version"] if job["submission_id"] else job.get("previous_version", 0)
        previous_format = rejected_format if job["submission_id"] else job.get("previous_format", "source")
        previous_kproof_sha256 = job.get("kproof_sha256") if job["submission_id"] else job.get("previous_kproof_sha256")
        self.record(ident, state="submitting", head=head, model=model, harness=harness, failures=failures,
                    previous_id=previous_id, previous_version=previous_version, previous_format=previous_format,
                    previous_kproof_sha256=previous_kproof_sha256, submission_id="", kproof_sha256=kproof_sha256,
                    version=current["merge_version"], skipped_version=0, diagnostic="", submit_format=submit_format)
        args = ["submit", "--model", model, "--harness", harness]
        if proof is None:
            official(repo, [*args, "--no-kproof"], env)
        else:
            with tempfile.TemporaryDirectory(prefix="kproof-", dir=self.args.state) as staging:
                artifact = Path(staging) / "proof.kproof"
                artifact.write_bytes(proof)
                official(repo, args, env, certificate=(artifact, bundle["source_sha256"], bundle["kproof_sha256"]))
        receipt = read(repo / ".git/goldbach-lease.json")["requested"]
        if not receipt.get("uploaded") or receipt.get("head") != head:
            raise GatewayError("official CLI did not confirm the upload")
        self.record(ident, state="submitted", failures=0, submission_id=receipt["submission_id"])

    def step(self, ident):
        job = self.jobs.get(ident, {})
        state = job.get("state")
        if state in TERMINAL - {"expired"} or state == "blocked":
            return
        poll = state in POLL or (state == "claimed" and time.time() - job.get("lease_checked_at", 0) >= 300)
        if poll:
            repo = self.checkout_path(ident)
            try:
                env = account_env(self.args.repo, job["account"])
                remote = self.reconcile(ident, job, repo, env)
            except (OSError, ValueError, KeyError) as exc:
                # A status check cannot upload anything. Leave its journal available for the next poll.
                diagnostic = str(exc) if isinstance(exc, GatewayError) else type(exc).__name__
                print(f"{ident}: status check failed: {diagnostic}", file=sys.stderr)
                return
            if not remote:
                return
        entry = self.catalogue.get(ident)
        registered = state == "submitting" and remote == "submitted"
        if not entry or job.get("root", entry["root"]) != entry["root"]:
            return
        if entry["inactive"] and not (registered and entry.get("claims_only_pause")):
            return
        task = self.policy(ident)
        pending_format = job.get("submit_format", "source")
        if registered:
            # Resume a registered upload with its original version and format.
            task = self.policy(ident, submit_format=pending_format)
            if task["merge_version"] != job["version"] or task.get("submit_format", "source") != pending_format:
                return
        account = task["account"]
        if not account or not self.eligible(task, entry, account, registered=registered):
            return
        if state not in {None, "expired"} and job["account"].lower() != account.lower():
            git_dir = self.checkout_path(ident) / ".git"
            if state != "claiming" or any((git_dir / name).exists() for name in
                                          ("goldbach-lease.json", "goldbach-claim-pending.json")):
                return
            self.record(ident, account=account, retry_after=0)
        if state in {"claimed", "rejected", "submitting"} and not task["source"]:
            return
        if state == "rejected" and task.get("submit_format", "source") == pending_format:
            # Older KProof journals could skip a revision without comparing certificates.
            skipped_version = job.get("skipped_version", 0)
            if pending_format == "kproof" and not job.get("kproof_sha256"):
                skipped_version = 0
            if task["merge_version"] <= max(job["version"], skipped_version):
                return
        if state == "submitting" and not registered and (
                task["merge_version"] > job["version"] or
                remote == "rejected" and task.get("submit_format", "source") != pending_format):
            # Keep the journal intact until submit has revalidated and prepared the replacement.
            if remote == "rejected":
                receipt = read(repo / ".git/goldbach-lease.json", {}).get("requested", {})
                rejected_head = receipt.get("head") if receipt.get("submission_id") == job["previous_id"] else None
                job = {**job, "state": "rejected", "head": rejected_head,
                       "submission_id": job["previous_id"], "version": job.get("previous_version", 0),
                       "submit_format": job.get("previous_format", "source"),
                       "kproof_sha256": job.get("previous_kproof_sha256")}
            else:
                job = {**job, "state": "claimed"}
        if not job or state == "expired":
            # Journal the new checkout before claiming. A restart must never reuse an expired lease.
            attempt = job.get("attempt", 0) + 1 if state == "expired" else 0
            self.jobs[ident] = {}
            self.record(ident, state="claiming", attempt=attempt, account=account, root=entry["root"],
                        version=0, submission_id="", published_sha="")
            job = self.jobs[ident]
        if not poll:
            env = account_env(self.args.repo, account)
            repo = self.checkout(self.checkout_path(ident))
        if self.ensure_lease(ident, job, entry, repo, env) and task["source"]:
            self.submit(ident, job, task, entry, repo, env, registered=registered)

    def cycle(self):
        plan = self.policy()
        existing = [i for i, j in self.jobs.items() if j["state"] not in TERMINAL | {"blocked"}]
        fresh = []
        if plan["account"] and plan["mode"] != "disabled":
            fresh = [i for i in plan["candidates"] if self.jobs.get(i, {}).get("state") in {None, "expired"}
                     and i in self.catalogue and not self.catalogue[i]["inactive"]]
        cooldown = max((j.get("retry_after", 0) for j in self.jobs.values()
                        if j["account"].lower() == plan["account"].lower()), default=0)
        for ident in [*existing, *fresh]:
            state = self.jobs.get(ident, {}).get("state")
            if state == "claiming" and (self.checkout_path(ident) / ".git/goldbach-lease.json").is_file():
                # The official CLI saved the lease before we journaled it. Poll with its owner
                # before applying the configured account, claim cooldown, or catalogue policy.
                self.record(ident, state="claimed", lease_checked_at=0, retry_after=0)
                state = "claimed"
            if state in {None, "claiming", "expired"} and time.time() < cooldown:
                continue
            # Only the desk knows which leases are currently active. DeskBusy
            # defers further claims while existing submissions keep getting polled.
            try:
                self.step(ident)
            except DeskBusy:
                cooldown = time.time() + 300
                self.record(ident, retry_after=cooldown)
            except (URLError, TimeoutError):
                print(f"{ident}: Host or network unavailable", file=sys.stderr)
            except (OSError, ValueError, KeyError) as exc:
                diagnostic = str(exc) if isinstance(exc, GatewayError) else type(exc).__name__
                job = self.jobs.get(ident)
                if job:
                    if job["state"] == "submitting":
                        failures = job.get("failures", 0) + 1
                        self.record(ident, failures=failures)
                        if failures >= 3:
                            self.record(ident, state="blocked", resume_state="submitting", diagnostic=diagnostic)
                    elif job["state"] not in POLL:
                        self.record(ident, state="blocked", resume_state=job["state"], diagnostic=diagnostic)
                print(f"{ident}: {diagnostic}", file=sys.stderr)
        fields = ("account", "state", "version", "submission_id", "published_sha")
        recent = sorted(self.jobs, key=lambda i: self.jobs[i]["updated"], reverse=True)[:100]
        request_json(self.args, API + "/report",
                     {"jobs": [dict(task=i, diagnostic=self.jobs[i].get("diagnostic", ""), **{k: self.jobs[i][k] for k in fields}) for i in recent]})


def main(argv=None):
    import fcntl  # The gateway runs on a dedicated POSIX machine.
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("sync", "run", "once", "retry"))
    parser.add_argument("--state", type=Path, required=True, help="private gateway directory outside all checkouts")
    parser.add_argument("--repo", type=Path, required=True, help="trusted official Goldbach main checkout")
    parser.add_argument("--url", required=True, help="ProofMesh Host URL")
    parser.add_argument("--task", help="blocked gap to retry")
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--sync-interval", type=int, default=86400,
                        help="seconds between catalogue updates in run mode, 0 for explicit sync only")
    parser.add_argument("--existing-only", action="store_true",
                        help="refresh catalogue entries for tasks already on the Host without importing new tasks")
    args = parser.parse_args(argv)
    args.token = os.environ.get("PROOFMESH_TOKEN")
    validate_host_url(args.url, secure_for="Goldbach gateway")
    if not args.token or args.interval < 1 or args.sync_interval < 0:
        parser.error("set PROOFMESH_TOKEN to a Host administrator credential and use a positive interval")
    args.state, args.repo = args.state.resolve(), args.repo.resolve()
    if args.state.is_relative_to(args.repo) or args.repo.is_relative_to(args.state):
        parser.error("use separate directories for the public checkout and private gateway state")
    args.state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.state.stat().st_mode & 0o077:
        parser.error("the gateway state directory must be private (0700)")
    with (args.state / "gateway.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        host_file = args.state / "host.json"
        if read(host_file, args.url.rstrip("/")) != args.url.rstrip("/"):
            parser.error("gateway state belongs to another Host")
        save(host_file, args.url.rstrip("/"))
        if args.action == "sync":
            return sync(args)
        if args.action == "retry":
            gateway = Gateway(args)
            job = gateway.jobs.get(args.task)
            if not job or job["state"] != "blocked":
                parser.error("--task must identify a blocked gateway job")
            gateway.record(args.task, state=job["resume_state"], failures=0, diagnostic="")
            return 0
        retry_sync_at = 0
        retry_partial = False
        catalog = args.state / "catalogue.json"
        while True:
            try:
                if args.action == "run" and time.time() >= retry_sync_at and (retry_partial or not catalog.exists() or
                        (args.sync_interval and time.time() - catalog.stat().st_mtime >= args.sync_interval)):
                    retry_sync_at = time.time() + 300
                    try:
                        retry_partial = bool(sync(args))
                    except (URLError, TimeoutError, GatewayError):
                        print("Catalogue refresh failed; retry in five minutes.", file=sys.stderr)
                if catalog.exists() or args.action == "once":
                    Gateway(args).cycle()
            except (URLError, TimeoutError):
                if args.action == "once":
                    raise
                print("ProofMesh Host unavailable", file=sys.stderr)
            if args.action == "once":
                return 0
            fcntl.flock(lock, fcntl.LOCK_UN)
            time.sleep(args.interval)
            fcntl.flock(lock, fcntl.LOCK_EX)
