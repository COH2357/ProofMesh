import base64
import io
import json
import secrets
import subprocess
from types import SimpleNamespace

import pytest

from proofmesh import goldbach_gateway as gw
from proofmesh.certificates import CertificateQueue
from proofmesh.goldbach_host import gateway_report
from proofmesh.service import record
from proofmesh.verifier import VerifyResult
from suite_helpers import mock_service
from test_v02_ops import team_server
from test_v20a_multi_planner_dispatch import roster
from test_v23_invites_and_hot_tokens import request


GAP = dict(id="L-demo-even", module="Conjectures.Demo.Even", file="lean/Conjectures/Demo/Even.lean",
           imports=[], statement="True", depth=2)


def git(repo, *args):
    return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()


def test_admin_policy_and_permissions(tmp_path):
    keys, tokens = roster(lead="admin", planner="planner", peer="prover")
    path = tmp_path / "settings"
    with mock_service(tmp_path / "test.db") as svc, team_server(svc, tokens, admin_settings_file=path) as base:
        for member in ("planner", "peer"):
            assert request(base, gw.API, token=keys[member])[0] == 403
            assert request(base, gw.API + "/report", {"jobs": []}, keys[member])[0] == 403
        key = keys["lead"]
        assert request(base, gw.API, token=key)[1]["mode"] == "disabled"
        for field, old, new in (("goldbach_account", "", "ProofTeam"),
                                ("goldbach_claim_mode", "disabled", "on_progress")):
            assert request(base, "/api/admin/settings", dict(key=field, value=new, expected=old), key)[0] == 200
        assert json.loads(path.read_text()) == dict(goldbach_account="ProofTeam", goldbach_claim_mode="on_progress")
        assert request(base, "/api/admin/settings", dict(key="goldbach_account", value="../bad", expected="ProofTeam"), key)[0] == 400
        svc.create_task(**gw.contract(GAP))
        assert request(base, gw.API, token=key)[1]["candidates"] == []
        with svc.db.transaction() as conn:
            conn.execute("UPDATE nodes SET status='VERIFIED'")
            conn.execute("UPDATE tasks SET status='PREFLIGHT_PASSED',merged_source='mock'")
        assert request(base, gw.API + "/" + GAP["id"], token=key)[1]["source"] is None
        assert request(base, gw.API, token=key)[1]["candidates"] == []
        assert request(base, gw.API + "/report", {"jobs": []}, key)[0] == 200
        assert request(base, "/api/admin/overview", token=key)[1]["gateway"]["jobs"] == []


def test_kproof_format_requires_an_enabled_certificate_queue(tmp_path):
    key = secrets.token_urlsafe()
    settings = tmp_path / "settings.json"
    field = "goldbach_submit_format"
    route = "/api/admin/settings"
    with mock_service(tmp_path / "host.db") as svc:
        with team_server(svc, token=key, admin_settings_file=settings) as base:
            controls = request(base, route, token=key)[1]["controls"]
            control, = [c for c in controls if c["key"] == field]
            assert list(control["choices"]) == ["source"]
            code, error = request(base, route, dict(key=field, value="kproof", expected="source"), key)
            assert code == 400 and "证书队列" in error["error"]
            assert not settings.exists()
        settings.write_text(json.dumps({field: "kproof"}))
        svc.create_task(**gw.contract(GAP))
        with svc.db.transaction() as conn:
            conn.execute("UPDATE tasks SET backend='lean',status='MERGED',merge_version=2,merged_source='toy'")
            conn.execute("""INSERT INTO certificate_jobs(task_id,merge_version,source_sha256,baseline_id,baseline_json,
                            created_at,status) VALUES(?,2,'fixture','fixture','{}',0,'READY')""", (GAP["id"],))
        with team_server(svc, token=key, admin_settings_file=settings) as base:
            assert request(base, gw.API, token=key)[1]["submit_format"] == "kproof"
            endpoint = gw.API + "/" + GAP["id"]
            assert request(base, endpoint, token=key)[1]["source"] is None
            controls = request(base, route, token=key)[1]["controls"]
            control, = [c for c in controls if c["key"] == field]
            assert control["value"] == "kproof" and control["disabled_choices"] == ["kproof"]
            assert request(base, route, dict(key=field, value="source", expected="kproof"), key)[0] == 200
            assert request(base, endpoint, token=key)[1]["source"] == "toy"

        settings.write_text(json.dumps({field: "kproof"}))
        svc.verifier.certificates = CertificateQueue(SimpleNamespace(db=svc.db))
        with team_server(svc, token=key, admin_settings_file=settings) as base:
            assert request(base, gw.API, token=key)[1]["submit_format"] == "kproof"


def test_failed_preflight_accepts_only_a_current_ready_certificate(tmp_path, monkeypatch):
    token = secrets.token_urlsafe()
    ident = GAP["id"]
    with mock_service(tmp_path / "host.db") as svc, team_server(svc, token=token) as base:
        svc.verifier.certificates = CertificateQueue(SimpleNamespace(db=svc.db))
        svc.create_task(**gw.contract(GAP))
        source = "theorem demo : True := by trivial"
        with svc.db.transaction() as conn:
            conn.execute("UPDATE tasks SET backend='lean',status='MERGED',merge_version=2,merged_source=?", (source,))
            conn.execute("""INSERT INTO certificate_jobs(task_id,merge_version,source_sha256,baseline_id,baseline_json,created_at)
                            VALUES(?,2,'fixture','fixture','{}',0)""", (ident,))
        monkeypatch.setattr(svc.verifier, "preflight", lambda *a, **kw:
                            VerifyResult(False, False, [], "worker unavailable", "", 0, None, "docker", False))
        assert not svc.run_preflight(ident)["ok"]

        def snapshot():
            code, task = request(base, gw.API + "/" + ident, token=token)
            assert code == 200 and task["status"] == "PREFLIGHT_FAILED"
            return task["source"]

        assert snapshot() is None
        with svc.db.transaction() as conn:
            conn.execute("UPDATE certificate_jobs SET status='READY'")
        assert snapshot() == source
        with svc.db.transaction() as conn:
            conn.execute("UPDATE tasks SET merge_version=3")
        assert snapshot() is None


@pytest.fixture
def official_repo(tmp_path, monkeypatch):
    repo = tmp_path / "official"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.name", "Test")
    git(repo, "config", "user.email", "test@example.invalid")
    (repo / "research").mkdir()
    (repo / "research/gaps.json").write_text(json.dumps({"gaps": [GAP]}))
    (repo / "research/problems.json").write_text("{}")
    git(repo, "add", "research")
    git(repo, "commit", "-qm", "fixture")
    # Redirect only the official clone URL to the synthetic repository for this test.
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "url." + repo.as_uri() + ".insteadOf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", gw.UPSTREAM)
    return repo


@pytest.mark.parametrize(("mode", "interruption", "submit_format"), [
    ("before_submit", "after", "source"), ("on_progress", "after", "source"),
    ("before_submit", "partial", "source"), ("before_submit", "replanned", "source"),
    ("before_submit", "partial", "kproof"), ("before_submit", "replanned", "kproof"),
    ("before_submit", "format_switch", "source"), ("before_submit", "format_switch", "kproof"),
    ("before_submit", "registered_format_switch", "source"),
])
def test_sync_claim_commit_submit_and_restart(tmp_path, monkeypatch, official_repo, mode, interruption, submit_format):
    repo, state = official_repo, tmp_path / "state"
    state.mkdir(mode=0o700)
    calls = []
    submitted = False
    claims_closed = False
    replanned = False
    expected_format = submit_format

    artifact = gw.KPROOF_MAGIC + b"test certificate"

    def official(checkout, argv, env=None, *, certificate=None):
        nonlocal submitted, replanned
        cmd = argv[0]
        if argv == ["submit", "--help"]:
            if interruption == "replanned" and not replanned:
                with svc.db.transaction() as conn:
                    conn.execute("UPDATE tasks SET status='ACTIVE',merged_source=NULL")
                replanned = True
            return "--harness {codex,other,unknown}"
        calls.append(cmd)
        if cmd == "catalogue-status":
            return json.dumps({"catalogue_revision": git(repo, "rev-parse", "HEAD"),
                               "gaps": [dict(id=GAP["id"], proved=False, generated=True, claims_closed=claims_closed, statement_sha256="revision")]})
        lease = checkout / ".git/goldbach-lease.json"
        if cmd == "claim":
            assert git(checkout, "status", "--porcelain") == ""
            git(checkout, "switch", "-qc", "fixture")
            gw.save(lease, dict(gap=GAP, handle="Team", branch="fixture"))
        elif cmd == "submit":
            assert ("--no-kproof" in argv) == (expected_format == "source")
            if expected_format == "kproof":
                path, source_sha, proof_sha = certificate
                assert path.read_bytes() == artifact
                assert source_sha == gw.digest((checkout / GAP["file"]).read_bytes())
                assert proof_sha == gw.digest(artifact)
            assert git(checkout, "diff", "--name-only", "main..HEAD") == GAP["file"]
            assert git(checkout, "status", "--porcelain") == ""
            if interruption == "partial" and calls.count("submit") == 1:
                gw.save(lease, {**gw.read(lease), "requested": {"uploaded": True, "submission_id": "older", "head": "previous"}})
                raise gw.GatewayError("interrupted before upload")
            if interruption in {"format_switch", "registered_format_switch"} and calls.count("submit") == 1:
                raise gw.GatewayError("interrupted before finishing upload")
            gw.save(lease, {**gw.read(lease), "requested": dict(uploaded=True, head=git(checkout, "rev-parse", "HEAD"),
                                                                submission_id="receipt")})
            submitted = True
            if interruption in ("after", "replanned"):
                raise gw.GatewayError("simulated interruption after upload")
        else:
            assert cmd == "status"
            if not submitted:
                remote_state = "working" if interruption == "format_switch" else "submitted"
                return json.dumps(dict(gap=GAP["id"], kind="prove", handle="Team", state=remote_state,
                                       submission_id=None if remote_state == "working" else "receipt"))
            return json.dumps(dict(gap=GAP["id"], kind="prove", handle="Team", state="accepted", submission_id="receipt", published_sha="a"*40))

    monkeypatch.setattr(gw, "official", official)
    monkeypatch.setattr(gw, "account_env", lambda *a: {})
    token = secrets.token_urlsafe()
    with mock_service(tmp_path / "host.db") as svc, team_server(svc, token=token) as base:
        svc.verifier.certificates = CertificateQueue(SimpleNamespace(db=svc.db))
        args = SimpleNamespace(url=base, token=token, state=state, repo=repo)
        assert gw.sync(args) == gw.sync(args) == 0
        assert len(svc.list_tasks()) == 1
        gateway = gw.Gateway(args)
        def setting(key, old, new):
            assert request(base, "/api/admin/settings", dict(key=key, value=new, expected=old), token)[0] == 200
        setting("goldbach_account", "", "Team")
        setting("goldbach_claim_mode", "disabled", mode)
        if submit_format == "kproof":
            setting("goldbach_submit_format", "source", submit_format)

        def complete_certificate(version, source):
            with svc.db.transaction() as conn:
                conn.execute("""INSERT INTO certificate_jobs (task_id, merge_version, source_sha256, baseline_id,
                    baseline_json, created_at, artifact, artifact_sha256, dependency_json, status)
                    VALUES (?, ?, ?, 'fixture', '{}', 0, ?, ?, '[]', 'READY')
                    ON CONFLICT(task_id) DO UPDATE SET merge_version=excluded.merge_version,
                    source_sha256=excluded.source_sha256""",
                             (GAP["id"], version, gw.digest(source.encode()), artifact, gw.digest(artifact)))
        with svc.db.transaction() as conn:
            conn.execute("UPDATE tasks SET backend='lean'")
            conn.execute("UPDATE nodes SET status='LEASED'")
        gateway.cycle()
        assert "claim" not in calls
        with svc.db.transaction() as conn:
            conn.execute("UPDATE nodes SET status='DECOMPOSED'")
            root = conn.execute("SELECT node_id FROM nodes").fetchone()[0]
            record(conn, root, 0, VerifyResult(True, True, [], "", "", 1, 1, "lean", True, ""))
        gateway.cycle()
        assert calls.count("claim") == int(mode == "on_progress")
        if mode == "on_progress":
            setting("goldbach_account", "Team", "Other")
        with svc.db.transaction() as conn:
            conn.execute("UPDATE tasks SET status='PREFLIGHT_PASSED',merge_version=1,merged_source='fixture'")
            record(conn, root, 0, VerifyResult(True, True, [], "", "", 1, 1, "docker", True, ""), tier="L2")
        if mode == "on_progress":
            gateway.cycle()
            assert "submit" not in calls
            setting("goldbach_account", "Other", "Team")
        if submit_format == "kproof":
            complete_certificate(0, "stale")
            gateway.cycle()
            assert "submit" not in calls
            complete_certificate(1, "fixture")
        gateway.cycle()
        if interruption == "replanned":
            assert calls.count("submit") == 0
            with svc.db.transaction() as conn:
                conn.execute("UPDATE tasks SET status='PREFLIGHT_PASSED',merge_version=2,merged_source='revised'")
            if submit_format == "kproof":
                complete_certificate(2, "revised")
            gateway.cycle()
        assert calls.count("submit") == 1 and gateway.jobs[GAP["id"]]["state"] == "submitting"
        if interruption == "partial":
            claims_closed = True
            assert gw.sync(args) == 0
            assert svc.get_task_overview(GAP["id"])["catalogue_paused"]
        restarted = gw.Gateway(args)
        if interruption in {"format_switch", "registered_format_switch"}:
            new_format = "kproof" if submit_format == "source" else "source"
            setting("goldbach_submit_format", submit_format, new_format)
            setting("goldbach_claim_mode", mode, "disabled")
            restarted.cycle()
            assert calls.count("submit") == 1
            setting("goldbach_claim_mode", "disabled", mode)
            if interruption == "format_switch":
                expected_format = new_format
                if new_format == "kproof":
                    restarted.cycle()
                    assert calls.count("submit") == 1
                    assert restarted.jobs[GAP["id"]]["state"] == "submitting"
                    complete_certificate(1, "fixture")
        restarted.cycle()
        restarted.cycle()
        assert calls.count("submit") == (2 if interruption in {"partial", "format_switch", "registered_format_switch"} else 1)
        assert calls.count("claim") == 1
        report = request(base, "/api/admin/overview", token=token)[1]["gateway"]["jobs"][0]
        assert report["state"] == "accepted" and report["version"] == (2 if replanned else 1) and report["published_sha"] == "a"*40


def test_official_cli_adapter_cannot_upload_without_the_certificate(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "goldbach.py").write_text("""
import hashlib
from pathlib import Path

def try_export_local_kproof(*args):
    raise AssertionError("The verified certificate should be reused")

def desk(operation, body):
    Path("uploaded").write_text(body["kproof_sha256"])

def main():
    candidate = Path("certificate.tmp")
    try_export_local_kproof(Path.cwd(), {}, "prove", candidate)
    desk("submit", {"source_sha256": "source", "kproof_sha256": hashlib.sha256(candidate.read_bytes()).hexdigest()})
""")
    artifact = tmp_path / "incoming"
    artifact.write_bytes(gw.KPROOF_MAGIC + b"test")
    sha = gw.digest(artifact.read_bytes())
    with pytest.raises(gw.GatewayError, match="official submit failed"):
        gw.official(tmp_path, ["submit"], certificate=(artifact, "source", "wrong"))
    assert not (tmp_path / "uploaded").exists()
    gw.official(tmp_path, ["submit"], certificate=(artifact, "source", sha))
    assert (tmp_path / "uploaded").read_text() == sha

def test_official_license_comment_is_preserved_in_merged_prelude():
    comment = "/- Copyright (c) the author. Apache-2.0. -/"
    payload = gw.contract({**GAP, "statement": "(\n" + comment + "\nTrue\n)"})
    assert payload["shared_prelude"] == comment
    assert payload["frozen_statement"] == "(\n\nTrue\n)"
    with pytest.raises(ValueError):
        gw.contract({**GAP, "statement": "True /- unclosed"})

def test_contract_includes_implicit_mathlib_and_accepts_legacy_imports():
    payload = gw.contract({**GAP, "imports": ["ResearchSupport.GRH"]})
    assert payload["imports"] == ["Mathlib", "ResearchSupport.GRH"]
    assert gw.matches({**payload, "imports": ["ResearchSupport.GRH"]}, payload)
    assert not gw.matches({**payload, "imports": ["Mathlib"]}, payload)


def test_gateway_pins_configured_gh_identity(monkeypatch, tmp_path):
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setenv("GH_HOST", "example.invalid")
    credential = secrets.token_urlsafe()
    calls = []

    def gh(repo, args, env):
        calls.append(args[1])
        if args[1] == "auth":
            assert args[-2:] == ["--user", "Team"]
            return credential
        assert env["GH_TOKEN"] == credential and env["GH_HOST"] == "github.com"
        return "team"

    monkeypatch.setattr(gw, "command", gh)
    assert gw.account_env(tmp_path, "Team")["GH_TOKEN"] == credential
    assert calls == ["auth", "api"]


def test_stale_local_lease_does_not_block_other_work(tmp_path, monkeypatch):
    first, second, third = ("L-demo-" + n for n in ("one", "two", "three"))
    gw.save(tmp_path / "catalogue.json", {i: {"inactive": False, "gap": {"depth": 2}} for i in (first, second, third)})
    jobs = {first: dict(state="claimed", account="Team", updated=0, version=0, published_sha="", submission_id="")}
    gw.save(tmp_path / "jobs.json", jobs)
    gateway = gw.Gateway(SimpleNamespace(state=tmp_path))
    monkeypatch.setattr(gateway, "policy", lambda: dict(mode="on_progress", account="Team", candidates=[first, second, third]))
    monkeypatch.setattr(gw, "request_json", lambda *args: None)
    attempted = []

    def step(i):
        attempted.append(i)
        if i == second:
            gateway.record(i, **{**jobs[first], "state": "claiming"})
            raise gw.DeskBusy("fleet limit")

    monkeypatch.setattr(gateway, "step", step)
    gateway.cycle()
    assert attempted == [first, second]
    gateway.cycle()
    assert attempted == [first, second, first]

@pytest.mark.parametrize("remote", ["expired", "released"])
def test_desk_closes_a_lease_even_after_task_leaves_catalogue(tmp_path, monkeypatch, remote):
    ident = GAP["id"]
    gw.save(tmp_path / "catalogue.json", {})
    gw.save(tmp_path / "jobs.json", {ident: dict(state="claimed", account="Team", updated=0, version=0,
                                                 published_sha="", submission_id="")})
    gateway = gw.Gateway(SimpleNamespace(state=tmp_path, repo=tmp_path, token=secrets.token_urlsafe()))
    def official(repo, argv, env):
        assert argv == ["status", "--json"]
        return json.dumps(dict(gap=ident, kind="prove", handle="Team", state=remote))
    monkeypatch.setattr(gw, "account_env", lambda *a: {})
    monkeypatch.setattr(gw, "official", official)
    gateway.step(ident)
    assert gw.read(tmp_path / "jobs.json")[ident]["state"] == remote


@pytest.fixture
def desk(tmp_path, monkeypatch, official_repo):
    ident = GAP["id"]
    args = SimpleNamespace(state=tmp_path, repo=official_repo, token=secrets.token_urlsafe())
    gw.save(tmp_path / "catalogue.json", {ident: dict(gap=GAP, root="root", problem="goldbach", inactive=False)})
    task = dict(**gw.contract(GAP), account="First", mode="on_progress", root="root",
                source=None, progress=True, backend="lean", merge_version=0)
    remote = dict(gap=ident, kind="prove", handle="First", state="working")
    claims, uploads, reports, formats = [], [], [], []
    default_artifact = gw.KPROOF_MAGIC + b"toy certificate"

    def host(args, endpoint, payload=None):
        if endpoint == gw.API:
            return dict(account=task["account"], mode=task["mode"], candidates=[ident])
        path, _, query = endpoint.partition("?submit_format=")
        if path == gw.API + "/" + ident:
            submit_format = query or task.get("submit_format", "source")
            source = task["source"]
            if submit_format == "kproof" and not task.get("certificates_enabled", True):
                source = None
            return {**task, "submit_format": submit_format, "source": source}
        if endpoint.endswith("/certificate?download=1"):
            assert task.get("certificates_enabled", True)
            artifact = default_artifact + task.get("certificate_revision", "").encode()
            return dict(status="READY", merge_version=task["merge_version"], lean=task["source"],
                        module=task["module_name"], statement=task["frozen_statement"],
                        kproof=base64.b64encode(artifact).decode(),
                        kproof_sha256=gw.digest(artifact), source_sha256=gw.digest(task["source"].encode()))
        if endpoint.endswith("/credits"):
            return dict(primary_model="model", primary_harness="other")
        assert endpoint == gw.API + "/report"
        reports.append(gateway_report(payload)["jobs"][0])

    def official(repo, argv, env, *, certificate=None):
        lease = repo / ".git/goldbach-lease.json"
        if argv[0] == "claim":
            claims.append((repo, env["login"]))
            if remote["state"] == "busy":
                raise gw.DeskBusy("handle_already_active")
            assert not lease.exists()
            git(repo, "switch", "-qc", "proof")
            gw.save(lease, dict(handle=env["login"], branch="proof", gap=GAP))
            remote.update(handle=env["login"], state="working")
        elif argv == ["status", "--json"]:
            assert env["login"] == gw.read(lease)["handle"]
            return json.dumps(remote)
        elif argv == ["submit", "--help"]:
            return "--harness {other}"
        else:
            assert argv[0] == "submit"
            head = git(repo, "rev-parse", "HEAD")
            previous = gw.read(lease).get("requested", {})
            if previous.get("uploaded") and previous["head"] == head:
                return  # The official CLI short-circuits an already uploaded commit.
            proof = (repo / GAP["file"]).read_text()
            uploads.append(proof)
            formats.append("kproof" if certificate else "source")
            if proof == "B":
                raise gw.GatewayError("interrupted before registration")
            receipt_id = proof + "-kproof" if certificate else proof
            if certificate and certificate[0].read_bytes() != default_artifact:
                receipt_id += "-" + certificate[2][:8]
            receipt = dict(submission_id=receipt_id, head=head, uploaded=True)
            gw.save(lease, {**gw.read(lease), "requested": receipt})
            remote.update(state="submitted", submission_id=receipt_id)

    monkeypatch.setattr(gw, "request_json", host)
    monkeypatch.setattr(gw, "account_env", lambda repo, account: {"login": account})
    monkeypatch.setattr(gw, "official", official)

    def cycle():
        gateway = gw.Gateway(args)  # Load only what survived the previous cycle.
        gateway.cycle()
        return gateway.jobs[ident]

    return SimpleNamespace(task=task, remote=remote, claims=claims, uploads=uploads, reports=reports, formats=formats, cycle=cycle)


def test_expired_early_claim_restarts_in_a_clean_checkout(desk, monkeypatch):
    now = gw.time.time()
    monkeypatch.setattr(gw.time, "time", lambda: now)
    assert desk.cycle()["state"] == "claimed"
    desk.remote["state"] = "expired"
    now += 301
    assert desk.cycle()["state"] == "expired"
    desk.task.update(account="Second", mode="before_submit")
    assert desk.cycle()["state"] == "expired"
    desk.task.update(source="A", merge_version=1)
    assert desk.cycle()["state"] == "submitted"
    (old_repo, first), (new_repo, second) = desk.claims
    assert old_repo != new_repo and (first, second) == ("First", "Second")
    desk.remote["state"] = "accepted"
    assert desk.cycle()["state"] == "accepted"
    assert desk.uploads == ["A"]


@pytest.mark.parametrize("binding", [None, "goldbach-lease.json", "goldbach-claim-pending.json"])
def test_account_switch_after_quota_refusal(desk, binding):
    desk.remote["state"] = "busy"
    job = desk.cycle()
    assert job["state"] == "claiming" and job["retry_after"] > gw.time.time()
    repo, _ = desk.claims[0]
    if binding:
        gw.save(repo / ".git" / binding, {"handle": "First"})
    desk.task["account"] = "Second"
    desk.remote["state"] = "working"
    job = desk.cycle()
    if binding:
        assert job["account"] == "First" and len(desk.claims) == 1
    else:
        assert job["state"] == "claimed" and desk.claims == [(repo, "First"), (repo, "Second")]
        assert job["retry_after"] == 0


@pytest.mark.parametrize("lease_state", ["working", "expired"])
def test_restart_after_official_claim_is_saved_and_account_changes(desk, monkeypatch, lease_state):
    now = gw.time.time()
    monkeypatch.setattr(gw.time, "time", lambda: now)
    record_job = gw.Gateway.record

    def interrupt_before_claimed(gateway, ident, **fields):
        if fields.get("state") == "claimed":
            raise SystemExit("simulated process exit")
        record_job(gateway, ident, **fields)

    with monkeypatch.context() as patch:
        patch.setattr(gw.Gateway, "record", interrupt_before_claimed)
        with pytest.raises(SystemExit, match="simulated process exit"):
            desk.cycle()
    old_repo, original_account = desk.claims[0]
    assert gw.read(old_repo.parent / "jobs.json")[GAP["id"]]["state"] == "claiming"
    assert (old_repo / ".git/goldbach-lease.json").is_file()
    desk.task.update(account="Second", source="A", merge_version=1)
    desk.remote["state"] = lease_state
    if lease_state == "working":
        job = desk.cycle()
        assert (job["state"], job["account"]) == ("claimed", original_account)
        now += 301
        desk.remote["state"] = "expired"
    assert desk.cycle()["state"] == "expired"
    assert len(desk.claims) == 1 and not desk.uploads
    assert desk.cycle()["state"] == "submitted"
    assert len(desk.claims) == 2 and desk.claims[1][0] != old_repo
    assert desk.claims[1][1] == "Second" and desk.uploads == ["A"]


@pytest.mark.parametrize("registered", [False, True])
def test_new_verified_revision_after_interrupted_resubmission(desk, registered):
    desk.task.update(source="A", merge_version=1)
    assert desk.cycle()["state"] == "submitted"
    desk.remote.update(state="rejected")
    assert desk.cycle()["state"] == "rejected"
    desk.task.update(source="B", merge_version=2)
    job = desk.cycle()
    assert job["state"] == "submitting" and job["previous_id"] == "A"
    desk.task.update(source="C", merge_version=3)
    if registered:
        repo, _ = desk.claims[0]
        lease = repo / ".git/goldbach-lease.json"
        gw.save(lease, {**gw.read(lease), "requested": dict(head=job["head"], submission_id="B", uploaded=False)})
        assert desk.cycle()["state"] == "submitting"  # Desk status still shows A.
        desk.remote.update(state="submitted", submission_id="B")
        for _ in range(4):
            assert desk.cycle()["state"] == "submitting"
        assert desk.uploads == ["A", "B"]
        desk.remote.update(state="rejected")
        assert desk.cycle()["state"] == "rejected"
    assert desk.cycle()["state"] == "submitted"
    desk.remote.update(state="accepted")
    job = desk.cycle()
    assert (job["state"], job["version"], job["submission_id"]) == ("accepted", 3, "C")
    assert desk.uploads == ["A", "B", "C"]


@pytest.mark.parametrize("registration", ["none", "local_receipt", "remote_receipt", "remote_working_id", "uploaded"])
def test_kproof_recovery_when_certificate_queue_is_disabled(desk, monkeypatch, registration):
    official = gw.official
    calls = []

    def interrupted(repo, argv, env, *, certificate=None):
        if argv == ["status", "--json"]:
            calls.append("status")
        if argv[0] != "submit" or argv == ["submit", "--help"]:
            return official(repo, argv, env)
        calls.append("kproof" if certificate else "source")
        if not certificate:
            assert "--no-kproof" in argv
            return official(repo, argv, env)
        if registration == "uploaded":
            official(repo, argv, env, certificate=certificate)
        elif registration == "local_receipt":
            lease = repo / ".git/goldbach-lease.json"
            receipt = dict(head=git(repo, "rev-parse", "HEAD"), submission_id="A-kproof", uploaded=False)
            gw.save(lease, {**gw.read(lease), "requested": receipt})
        elif registration in {"remote_receipt", "remote_working_id"}:
            desk.remote.update(submission_id="A-kproof",
                               state="submitted" if registration == "remote_receipt" else "working")
        raise gw.GatewayError("simulated interruption")

    monkeypatch.setattr(gw, "official", interrupted)
    desk.task.update(source="A", merge_version=1, submit_format="kproof")
    initial = desk.cycle()
    assert initial["state"] == "submitting" and calls == ["kproof"]
    desk.task.update(submit_format="source", certificates_enabled=False)

    # A response for a different account cannot authorize retrying the upload.
    desk.remote["handle"] = "Other"
    assert desk.cycle()["state"] == "submitting"
    assert calls == ["kproof", "status"]
    desk.remote["handle"] = "First"

    if registration == "none":
        desk.task["source"] = None
        assert desk.cycle()["state"] == "submitting"
        assert calls == ["kproof", "status", "status"]
        desk.task["source"] = "A"
        job = desk.cycle()
        assert (job["state"], job["submit_format"], job["head"]) == ("submitted", "source", initial["head"])
        assert calls == ["kproof", "status", "status", "status", "source"]
        assert desk.cycle()["state"] == "submitted"
        assert desk.uploads == ["A"] and desk.formats == ["source"]
        desk.remote.update(state="accepted")
    else:
        waiting = "submitted" if registration == "uploaded" else "submitting"
        for _ in range(2):
            assert desk.cycle()["state"] == waiting
        assert calls == ["kproof", "status", "status", "status"]
        assert desk.formats == (["kproof"] if registration == "uploaded" else [])
        desk.remote.update(state="accepted", submission_id="A-kproof")
    assert desk.cycle()["state"] == "accepted"
    assert desk.cycle()["state"] == "accepted"
    assert len(desk.claims) == 1
    assert calls.count("source") == int(registration == "none")


def test_format_recovery_does_not_resubmit_an_identical_rejected_source(desk, monkeypatch):
    official = gw.official
    desk.task.update(source="A", merge_version=1)
    first = desk.cycle()
    desk.remote.update(state="rejected")
    assert desk.cycle()["state"] == "rejected"

    def interrupt_before_registration(repo, argv, env, *, certificate=None):
        if certificate:
            raise gw.GatewayError("simulated interruption before registration")
        return official(repo, argv, env)

    monkeypatch.setattr(gw, "official", interrupt_before_registration)
    desk.task.update(submit_format="kproof")
    pending = desk.cycle()
    assert pending["state"] == "submitting" and pending["previous_id"] == first["submission_id"]
    desk.task.update(submit_format="source", certificates_enabled=False)
    recovered = desk.cycle()
    assert (recovered["state"], recovered["submission_id"], recovered["submit_format"]) == ("rejected", "A", "source")
    desk.cycle()
    assert desk.uploads == ["A"] and len(desk.claims) == 1


def test_status_timeouts_after_upload_keep_polling(desk, monkeypatch):
    desk.task.update(source="A", merge_version=1)
    record_job = gw.Gateway.record

    def interrupt(gateway, ident, **fields):
        if fields.get("state") == "submitted":
            raise SystemExit
        record_job(gateway, ident, **fields)

    with monkeypatch.context() as patch:
        patch.setattr(gw.Gateway, "record", interrupt)
        with pytest.raises(SystemExit):
            desk.cycle()

    def timeout(repo, argv, env):
        assert argv == ["status", "--json"]
        raise gw.GatewayError("official status failed")

    with monkeypatch.context() as patch:
        patch.setattr(gw, "official", timeout)
        for _ in range(4):
            job = desk.cycle()
            assert job["state"] == "submitting" and job["failures"] == 0
    desk.remote.update(state="accepted")
    assert desk.cycle()["state"] == "accepted"
    assert desk.uploads == ["A"]


@pytest.mark.parametrize("interrupted", [False, True])
def test_rejected_receipt_keeps_its_version_when_a_revision_is_skipped(desk, interrupted):
    desk.task.update(source="A", merge_version=1)
    desk.cycle()
    desk.remote.update(state="rejected")
    assert desk.cycle()["state"] == "rejected"
    if interrupted:
        desk.task.update(source="B", merge_version=2)
        assert desk.cycle()["state"] == "submitting"
        assert desk.reports[-1]["submission_id"] == ""
    desk.task.update(source="A", merge_version=3)
    skipped = desk.cycle()
    assert skipped["skipped_version"] == 3
    assert (desk.reports[-1]["version"], desk.reports[-1]["submission_id"]) == (1, "A")
    assert "3" in desk.reports[-1]["diagnostic"]
    assert desk.cycle()["updated"] == skipped["updated"]
    desk.task.update(source="C", merge_version=4)
    assert desk.cycle()["state"] == "submitted"
    assert (desk.reports[-1]["version"], desk.reports[-1]["submission_id"]) == (4, "C")
    assert desk.reports[-1]["diagnostic"] == ""


@pytest.mark.parametrize(("revision", "interrupted"), [(1, False), (2, False), (3, True)])
def test_rejected_source_does_not_deduplicate_kproof(desk, revision, interrupted):
    desk.task.update(source="A", merge_version=1)
    first = desk.cycle()
    desk.remote.update(state="rejected")
    rejected = desk.cycle()
    assert rejected["state"] == "rejected"
    journal = desk.claims[0][0].parent / "jobs.json"
    rejected.pop("submit_format")  # Existing installations only submitted source.
    gw.save(journal, {GAP["id"]: rejected})
    if interrupted:
        desk.task.update(source="B", merge_version=2)
        assert desk.cycle()["state"] == "submitting"
    desk.task.update(source="A", merge_version=revision, submit_format="kproof")
    retried = desk.cycle()
    assert retried["state"] == "submitted" and retried["head"] != first["head"]
    assert retried["submission_id"] == "A-kproof"
    assert desk.formats == (["source", "source", "kproof"] if interrupted else ["source", "kproof"])
    desk.remote.update(state="rejected")
    assert desk.cycle()["state"] == "rejected"
    desk.task["merge_version"] += 1
    assert desk.cycle()["skipped_version"] == revision + 1
    assert desk.uploads.count("A") == 2


@pytest.mark.parametrize("history", ["rejected", "interrupted", "legacy_skip"])
def test_rejected_kproof_deduplicates_only_matching_source_and_certificate(desk, history):
    desk.task.update(source="A", merge_version=1, submit_format="kproof")
    first = desk.cycle()
    desk.remote.update(state="rejected")
    rejected = desk.cycle()
    assert rejected["state"] == "rejected" and rejected["kproof_sha256"]
    version = 2
    if history == "legacy_skip":
        # Earlier gateways skipped the new certificate without knowing the rejected digest.
        rejected.pop("kproof_sha256")
        rejected["skipped_version"] = version
        journal = desk.claims[0][0].parent / "jobs.json"
        gw.save(journal, {GAP["id"]: rejected})
    else:
        if history == "interrupted":
            desk.task.update(source="B", merge_version=version, certificate_revision="interrupted")
            assert desk.cycle()["state"] == "submitting"
            version += 1
        desk.task.update(source="A", merge_version=version, certificate_revision="")
        skipped = desk.cycle()
        assert skipped["skipped_version"] == version
        assert (skipped["head"], skipped["kproof_sha256"]) == (first["head"], first["kproof_sha256"])
        assert desk.cycle()["updated"] == skipped["updated"]
        version += 1

    desk.task.update(merge_version=version, certificate_revision="replacement")
    replacement = desk.cycle()
    assert replacement["state"] == "submitted" and replacement["version"] == version
    for field in ("head", "submission_id", "kproof_sha256"):
        assert replacement[field] != first[field]
    repo = desk.claims[0][0]
    assert git(repo, "diff", first["head"], replacement["head"], "--", GAP["file"]) == ""
    desk.remote.update(state="rejected")
    assert desk.cycle()["state"] == "rejected"
    desk.task["merge_version"] += 1
    assert desk.cycle()["skipped_version"] == version + 1
    assert desk.uploads == (["A", "B", "A"] if history == "interrupted" else ["A", "A"])


def test_repeated_upload_failures_still_block_the_pending_version(desk):
    desk.task.update(source="A", merge_version=1)
    desk.cycle()
    desk.remote.update(state="rejected")
    desk.cycle()
    desk.task.update(source="B", merge_version=2)
    for attempt in range(1, 4):
        job = desk.cycle()
        assert job["failures"] == attempt
    assert job["state"] == "blocked" and desk.uploads == ["A", "B", "B", "B"]
    assert (desk.reports[-1]["version"], desk.reports[-1]["submission_id"]) == (2, "")


def test_legacy_skipped_receipt_does_not_guess_an_unknown_version(desk):
    desk.task.update(source="A", merge_version=1)
    desk.cycle()
    desk.remote.update(state="rejected")
    job = desk.cycle()
    journal = desk.claims[0][0].parent / "jobs.json"
    job.pop("skipped_version")
    job.update(version=5, diagnostic="证明与主站已拒绝的提交相同")
    gw.save(journal, {GAP["id"]: job})
    desk.task.update(merge_version=5)
    restored = desk.cycle()
    assert restored["skipped_version"] == 5
    assert (desk.reports[-1]["version"], desk.reports[-1]["submission_id"]) == (0, "A")
    assert desk.uploads == ["A"]


@pytest.mark.parametrize(("paused_at", "reason"), [
    (None, "answer_review"), ("before_review", "answer_review"), ("during_review", "answer_review"),
    ("import_in_review", "answer_review"), ("import_in_review", "claims_closed"),
])
def test_catalogue_reopens_dispatch_without_overriding_local_policy(tmp_path, monkeypatch, official_repo, paused_at, reason):
    keys, tokens = roster(lead="admin", planner="planner")
    ident = GAP["id"]
    policy = "/api/tasks/" + ident + "/policy"
    state = tmp_path / "gateway"
    state.mkdir()

    def official(repo, argv):
        assert argv == ["catalogue-status", "--problem", "goldbach"]
        published = json.loads((repo / "research/gaps.json").read_text())["gaps"][0]
        return json.dumps({"catalogue_revision": git(repo, "rev-parse", "HEAD"),
                           "gaps": [dict(id=ident, proved=False, generated=True, statement_sha256="same-statement",
                                         claims_closed=published.get("claims_closed", False))]})

    monkeypatch.setattr(gw, "official", official)

    def review(enabled):
        gap = {**GAP, reason: True} if enabled else GAP
        (official_repo / "research/gaps.json").write_text(json.dumps({"gaps": [gap]}))
        git(official_repo, "commit", "-qam", "Change review status")

    with mock_service(tmp_path / "host.db") as svc, team_server(svc, tokens) as base:
        args = SimpleNamespace(url=base, token=keys["lead"], state=state, repo=official_repo)
        if paused_at == "import_in_review":
            review(True)
        assert gw.sync(args) == 0

        def visible():
            return bool(svc.get_dispatch_queue(model_id="gpt-5.4")["queue"])

        assert visible() == (paused_at != "import_in_review")
        if paused_at == "before_review":
            assert request(base, policy, dict(dispatch_enabled=False), keys["lead"])[0] == 200
        if paused_at != "import_in_review":
            review(True)
        assert gw.sync(args) == 0
        assert not svc.claim_next_node("worker", model_id="gpt-5.4")["dispatched"]
        if paused_at == "during_review":
            assert request(base, policy, dict(dispatch_enabled=False), keys["lead"])[0] == 200
        assert request(base, policy, dict(tags=["team"]), keys["lead"])[0] == 200
        assert request(base, gw.API + "/catalogue/" + ident, dict(catalogue_paused=False), keys["planner"])[0] == 403
        assert request(base, policy, dict(catalogue_paused=False), keys["planner"])[0] == 403
        details = svc.get_task_overview(ident)
        assert details["catalogue_paused"] and details["tags"] == ["team"]
        if paused_at == "import_in_review":
            assert request(base, policy, dict(dispatch_enabled=True), keys["lead"])[0] == 200
        assert not visible()
        review(False)
        assert gw.sync(args) == gw.sync(args) == 0
        assert visible() == (paused_at in (None, "import_in_review"))
        assert request(base, policy, dict(dispatch_enabled=True), keys["lead"])[0] == 200
        result = svc.claim_next_node("worker", model_id="gpt-5.4", required_tags=["team"])
        assert result["dispatched"] and result["task_id"] == ident


def test_generated_gap_reopens_after_catalogue_metadata_changes(tmp_path, monkeypatch, official_repo):
    ident = "L-demo-generated"
    gap = {**GAP, "id": ident, "answer_review": True}
    args = SimpleNamespace(repo=official_repo, state=tmp_path, token=secrets.token_urlsafe())
    fetches = []

    def official(repo, argv):
        assert argv == ["catalogue-status", "--problem", "goldbach"]
        return json.dumps(dict(catalogue_revision=git(repo, "rev-parse", "HEAD"),
                               gaps=[dict(id=ident, proved=False, generated=True, statement_sha256="unchanged")]))

    def fetch(url, timeout):
        fetches.append(url)
        return io.BytesIO(json.dumps(gap).encode())

    monkeypatch.setattr(gw, "official", official)
    monkeypatch.setattr(gw, "build_opener", lambda *args: SimpleNamespace(open=fetch))
    with mock_service(tmp_path / "host.db") as svc, team_server(svc, token=args.token) as base:
        args.url = base
        assert gw.sync(args) == 0
        assert not svc.claim_next_node("worker", model_id="gpt-5.4")["dispatched"]
        gap.pop("answer_review")
        git(official_repo, "commit", "--allow-empty", "-qm", "New published catalogue")
        assert gw.sync(args) == gw.sync(args) == 0
        assert len(fetches) == 3
        assert svc.claim_next_node("worker", model_id="gpt-5.4")["task_id"] == ident


def test_existing_only_sync_recovers_generated_gap_and_tracks_claim_status(tmp_path, monkeypatch, official_repo):
    ident = "L-demo-generated"
    gap = dict(GAP, id=ident, claims_closed=True)
    existing = dict(id=ident, proved=False, generated=True, statement_sha256="stable")
    manifest = dict(catalogue_revision=git(official_repo, "rev-parse", "HEAD"),
                    gaps=[existing, dict(existing, id=GAP["id"])])
    args = SimpleNamespace(repo=official_repo, state=tmp_path, token=secrets.token_urlsafe(), existing_only=True)
    monkeypatch.setattr(gw, "official", lambda *_: json.dumps(manifest))
    fetches = []

    def fetch(url, timeout):
        fetches.append(url)
        return io.BytesIO(json.dumps(gap).encode())

    monkeypatch.setattr(gw, "build_opener", lambda *_: SimpleNamespace(open=fetch))
    with mock_service(tmp_path / "host.db") as svc, team_server(svc, token=args.token) as base:
        args.url = base
        svc.create_task(**gw.contract(gap))
        root = gw.request_json(args, gw.API + "/catalogue")[ident]["root"]
        assert gw.sync(args) == 0
        entry = gw.read(tmp_path / "catalogue.json")[ident]
        assert entry["inactive"] and entry["root"] == root
        # Migrate a gateway cache written before claims_closed was stored.
        del entry["gap"]["claims_closed"]
        gw.save(tmp_path / "catalogue.json", {ident: entry})
        assert gw.sync(args) == 0
        assert gw.read(tmp_path / "catalogue.json")[ident]["inactive"]
        assert not svc.get_dispatch_queue(model_id="gpt-5.4")["queue"]
        # The compact manifest can omit claim status for the lifetime of a revision.
        for closed in (False, True):
            gap["claims_closed"] = closed
            assert gw.sync(args) == 0
            assert svc.get_task_overview(ident)["catalogue_paused"] is closed
            assert gw.Gateway(args).catalogue[ident]["inactive"] is closed
            assert bool(svc.get_dispatch_queue(model_id="gpt-5.4")["queue"]) is not closed
        detail_fetches = len(fetches)
        for closed in (False, True):
            existing["claims_closed"] = closed
            assert gw.sync(args) == 0
            catalogue = gw.read(tmp_path / "catalogue.json")
            assert set(catalogue) == {ident}
            assert catalogue[ident]["inactive"] is closed
            assert svc.get_task_overview(ident)["catalogue_paused"] is closed
        assert gw.request_json(args, gw.API + "/catalogue").keys() == {ident}
        assert len(fetches) == detail_fetches


@pytest.mark.parametrize("existing_only", [False, True])
def test_depth_filter_applies_to_imports_existing_tasks_and_old_gateway_state(
        tmp_path, monkeypatch, official_repo, existing_only):
    cases = [
        ("original", False, 0), ("first", True, 1), ("second", True, 2),
        ("deep", True, 8), ("unknown", True, None), ("text", True, "3"),
        ("missing-flag", None, 3),
    ]
    details, manifest, eligible, existing = {}, [], set(), set()
    for label, generated, depth in cases:
        for imported in (True, False):
            ident = f"L-demo-{label}-{'existing' if imported else 'new'}"
            gap = dict(GAP, id=ident)
            gap.pop("depth")
            if depth is not None:
                gap["depth"] = depth
            details[ident] = gap
            item = dict(id=ident, proved=False, statement_sha256="stable")
            if generated is not None:
                item["generated"] = generated
            manifest.append(item)
            if imported:
                existing.add(ident)
            if label in ("second", "deep") and (imported or not existing_only):
                eligible.add(ident)
    revision = git(official_repo, "rev-parse", "HEAD")
    monkeypatch.setattr(gw, "official", lambda *_: json.dumps(dict(catalogue_revision=revision, gaps=manifest)))

    def fetch(url, timeout):
        return io.BytesIO(json.dumps(details[url.split("lemma=")[1]]).encode())

    monkeypatch.setattr(gw, "build_opener", lambda *_: SimpleNamespace(open=fetch))
    args = SimpleNamespace(repo=official_repo, state=tmp_path, token=secrets.token_urlsafe(), existing_only=existing_only)
    with mock_service(tmp_path / "host.db") as svc, team_server(svc, token=args.token) as base:
        args.url = base
        for ident in existing:
            svc.create_task(**gw.contract(details[ident]))
        before = gw.request_json(args, gw.API + "/catalogue")
        legacy = {ident: dict(inactive=False, root=before[ident]["root"],
                              gap={k: v for k, v in details[ident].items() if k != "depth"}) for ident in existing}
        gw.save(tmp_path / "catalogue.json", legacy)
        assert gw.Gateway(args).catalogue == {}
        assert gw.sync(args) == gw.sync(args) == 0
        assert set(gw.Gateway(args).catalogue) == eligible
        after = gw.request_json(args, gw.API + "/catalogue")
        assert set(after) == existing | eligible
        for ident in existing:
            assert after[ident]["root"] == before[ident]["root"]
            assert after[ident]["catalogue_paused"] == (ident not in eligible)
            if ident not in eligible:
                with pytest.raises(ValueError, match="not open"):
                    svc.claim_node(after[ident]["root"], "worker", model_id="gpt-5.4")
                task = gw.request_json(args, gw.API + "/" + ident)
                task.update(backend="lean", account="Team", mode="before_submit", source="ready")
                assert not gw.Gateway.eligible(task, legacy[ident], "Team")
        assert {row["task_id"] for row in svc.get_dispatch_queue(model_id="gpt-5.4")["queue"]} == eligible
        item = next(item for item in manifest if item["id"] == "L-demo-second-existing")
        for depth in (1, 2):
            item["depth"] = depth
            assert gw.sync(args) == 0
            assert (item["id"] in gw.Gateway(args).catalogue) == (depth == 2)
            assert svc.get_task_overview(item["id"])["catalogue_paused"] == (depth == 1)


@pytest.mark.parametrize("generated,depth,detail_error", [
    (False, 0, False), (True, 1, False), (True, 2, True),
])
def test_existing_only_preserves_unverified_host_task(
        tmp_path, monkeypatch, official_repo, capsys, generated, depth, detail_error):
    ident = "L-demo-collision"
    gap = dict(GAP, id=ident, depth=depth)
    item = dict(id=ident, generated=generated, statement_sha256="stable", proved=False)
    manifest = dict(catalogue_revision=git(official_repo, "rev-parse", "HEAD"), gaps=[item])
    monkeypatch.setattr(gw, "official", lambda *_: json.dumps(manifest))

    def fetch(url, timeout):
        if detail_error:
            raise gw.HTTPError(url, 404, "not found", {}, None)
        return io.BytesIO(json.dumps(gap).encode())

    monkeypatch.setattr(gw, "build_opener", lambda *_: SimpleNamespace(open=fetch))
    args = SimpleNamespace(repo=official_repo, state=tmp_path, token=secrets.token_urlsafe(), existing_only=True)
    with mock_service(tmp_path / "host.db") as svc, team_server(svc, token=args.token) as base:
        args.url = base
        svc.create_task(**gw.contract(dict(gap, statement="False")))
        assert gw.sync(args) == 1
        error = capsys.readouterr().err
        assert ident in error
        assert ("HTTP 404" if detail_error else "frozen task differs") in error
        assert not svc.get_task_overview(ident)["catalogue_paused"]
        assert gw.Gateway(args).catalogue == {}
        assert svc.claim_next_node("worker", model_id="gpt-5.4")["task_id"] == ident


def test_detail_outage_does_not_block_other_reopened_gaps(tmp_path, monkeypatch, official_repo):
    first, second = "L-demo-reopening", "L-demo-outage"
    manifest = dict(catalogue_revision=git(official_repo, "rev-parse", "HEAD"), gaps=[
        dict(id=key, generated=True, statement_sha256="unchanged", proved=False) for key in (first, second)])
    monkeypatch.setattr(gw, "official", lambda *_: json.dumps(manifest))
    closed, unavailable = True, False

    def fetch(url, timeout):
        key = url.split("lemma=")[1]
        if unavailable and key == second:
            raise gw.HTTPError(url, 503, "unavailable", {}, None)
        return io.BytesIO(json.dumps(dict(GAP, id=key, claims_closed=closed)).encode())

    monkeypatch.setattr(gw, "build_opener", lambda *_: SimpleNamespace(open=fetch))
    args = SimpleNamespace(repo=official_repo, state=tmp_path, token=secrets.token_urlsafe())
    with mock_service(tmp_path / "host.db") as svc, team_server(svc, token=args.token) as args.url:
        assert gw.sync(args) == 0
        closed, unavailable = False, True
        assert gw.sync(args) == 1
        catalog = gw.Gateway(args).catalogue
        assert set(catalog) == {first} and not catalog[first]["inactive"]
        assert not svc.get_task_overview(first)["catalogue_paused"]
        assert svc.get_task_overview(second)["catalogue_paused"]
        unavailable = False
        assert gw.sync(args) == 0
        assert not gw.Gateway(args).catalogue[second]["inactive"]
