"""Operator commands, task-scoped telemetry and role-aware console contract."""

import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from proofmesh import __version__, cli
from proofmesh.dashboard import CLI_INSTALL, PAGE
from proofmesh.db import ProofMeshDB
from proofmesh.server import ProofMeshHTTPServer
from proofmesh.rpc import tools_fingerprint
from proofmesh.service import ProofMeshService
from proofmesh.verifier import Verifier


def test_doctor_explicit_paths_and_optional_tools(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.shutil, "which", lambda tool, **kwargs: None)
    monkeypatch.setenv("PROOFMESH_LEAN_PROJECT", str(tmp_path))
    assert cli.main(["doctor", "--no-auto-discover", "--json"]) == 0
    checks = json.loads(capsys.readouterr().out)["checks"]
    assert checks["python"]["ok"] and not checks["lake"]["ok"]
    for name in ("lean-project", "goldbach-repo", "toolkit-dir"):
        assert cli.main(["doctor", "--no-auto-discover", "--" + name, str(tmp_path)]) == 1
        assert "FAIL" in capsys.readouterr().out
    for name in ("tools/goldbach.py", ".github/scripts/outside-guard.mjs", "scripts/check_guards.py",
                 "lakefile.toml", ".lake/packages/mathlib/.lake/build/lib/lean/Mathlib.olean"):
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.touch()
    monkeypatch.setattr(cli.shutil, "which", lambda name, **kwargs: "/bin/" + name)
    version = "4.36.0"
    def run(cmd, *, cwd, **kwargs):
        assert cmd == ["/bin/lake", "env", "lean", "--version"]
        assert cwd == tmp_path
        return SimpleNamespace(stdout=f"Lean (version {version}, fixture)", returncode=0)
    monkeypatch.setattr(cli.subprocess, "run", run)
    args = ["doctor", "--no-auto-discover", "--json", "--lean-project", str(tmp_path), "--goldbach-repo", str(tmp_path),
            "--toolkit-dir", str(tmp_path)]
    assert cli.main(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] and report["checks"]["pinned_4.36.0"]["ok"]
    version = "4.36.01"
    assert cli.main(args) == 1


def test_init_tokens_private_atomic_rotation(tmp_path, capsys):
    path = tmp_path / "members.json"
    for planner, provers in [
        ("", "a"), ("a:b", "p"), ("a", "a"), ("a", "p,p"), ("a", "p, "), ("a", ""), ("a", "b:c"),
    ]:
        assert cli.main(["init-tokens", "--planner", planner, "--provers", provers, "--out", str(path)]) == 1, (planner, provers)
        assert not path.exists()
    args = ["init-tokens", "--planner", "p", "--provers", "a,b", "--out", str(path)]
    assert cli.main(args) == 0
    tokens = json.loads(path.read_text())
    out = capsys.readouterr().out
    assert str(path) in out and "planner p" in out and all(k not in out for k in tokens)
    assert all(len(k) >= 43 for k in tokens)
    assert {i["member_id"]: i["role"] for i in tokens.values()} == {"p": "planner", "a": "prover", "b": "prover"}
    if sys.platform != "win32":
        # Windows has no POSIX permission bits: os.stat reports 0o666 whatever the
        # file was created with, so the 0600 tightening can only be asserted on POSIX.
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    before = path.stat().st_ino
    assert cli.main(args) == 1
    assert json.loads(path.read_text()) == tokens
    capsys.readouterr()
    assert cli.main([*args, "--force", "--print-secrets"]) == 0
    rotated = json.loads(capsys.readouterr().out)
    assert rotated == json.loads(path.read_text()) and not (tokens.keys() & rotated.keys())
    assert path.stat().st_ino != before
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert list(tmp_path.iterdir()) == [path]


def test_simultaneous_init_cannot_overwrite(tmp_path):
    path = tmp_path / "tokens"
    def write(member):
        return cli.main(["init-tokens", "--planner", member, "--out", str(path)])
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(write, ["first", "second"]))
    assert sorted(results) == [0, 1]
    [entry] = json.loads(path.read_text()).values()
    assert entry["member_id"] == ["first", "second"][results.index(0)]


@pytest.fixture
def blackboard(tmp_path, monkeypatch):
    monkeypatch.delenv("PROOFMESH_L2_IMAGE", raising=False)
    with closing(ProofMeshDB(tmp_path / "board.db")) as db:
        svc = ProofMeshService(db, Verifier("mock"))
        svc.create_task("Conjectures.Demo.Status", "True", task_id="first", root_node_id="root",
                        allowed_imports=["ResearchSupport.GRH"],
                        child_specs=[{"node_id": "fact", "statement": "True"},
                                     {"node_id": "step", "statement": "True", "depends_on": ["fact"]}],
                        glue_proof="by exact step")
        svc.create_task("Conjectures.Demo.Other", "True", task_id="other", root_node_id="second")
        svc.claim_node("second", "b", model_id="gpt-5.4")
        svc.submit_proof("second", "b", "by trivial")
        yield svc


@contextmanager
def live(svc):
    roster = {role: "pm_" + secrets.token_urlsafe(32) for role in ("planner", "prover")}
    tokens = {k: dict(role=role, member_id=role + "-one") for role, k in roster.items()}
    with ProofMeshHTTPServer(("127.0.0.1", 0), svc, tokens=tokens) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", roster
        finally:
            server.shutdown()
            thread.join()


@pytest.mark.parametrize("mode", ["db", "url"])
def test_status_export_and_credits(tmp_path, blackboard, capsys, mode, monkeypatch):
    from contextlib import nullcontext

    with live(blackboard) if mode == "url" else nullcontext() as remote:
        if remote:
            base, tokens = remote
            source = ["--url", base, "--token", tokens["prover"]]
            assert cli.main(["status", "--url", base, "--token", ""]) == 1
            assert "401" in capsys.readouterr().err
        else:
            source = ["--db", str(tmp_path / "board.db")]
        assert cli.main(["status", *source, "--json"]) == 0
        assert [t["task_id"] for t in json.loads(capsys.readouterr().out)] == ["first", "other"]
        assert cli.main(["status", "missing", *source]) == 1
        blackboard.claim_node("fact", "alice", model_id="gpt-5.4")
        with blackboard.db.transaction() as conn:
            conn.execute("UPDATE nodes SET status='NEEDS_REPLAN' WHERE node_id='step'")
        assert cli.main(["status", "first", *source, "--json"]) == 0
        summary = json.loads(capsys.readouterr().out)
        assert summary["node_counts"]["LEASED"] == 1 and summary["needs_replan"] == ["step"]
        assert summary["status"] == "ACTIVE" and summary["depends_on"] == {"step": ["fact"]}
        [lease] = summary["active_leases"]
        assert lease["holder"] == "alice" and lease["node_id"] == "fact" and lease["remaining_seconds"] > 0
        assert cli.main(["status", "first", *source]) == 0
        out = capsys.readouterr().out
        assert "NEEDS_REPLAN step" in out and "step depends_on fact" in out
        path = tmp_path / "Proof.lean"
        path.write_text("previous")
        export_source = ["--url", base, "--token", tokens["planner"]] if remote else source
        if remote:
            assert cli.main(["export-merged", "first", *source, "--out", str(path)]) == 1
            assert "403" in capsys.readouterr().err
        export = ["export-merged", "first", *export_source]
        assert cli.main([*export, "--out", str(path)]) == 1 and path.read_text() == "previous"
        assert "no merged proof" in capsys.readouterr().err
        blackboard.submit_proof("fact", "alice", "by trivial")
        blackboard.replan_node("step", proof_body="by trivial")
        proof = blackboard.get_merged_proof("first")["merged_source"]
        assert cli.main(export) == 0 and capsys.readouterr().out == proof
        ok = False
        def audit(self, source, theorem, *, allowed_imports):
            assert self.backend == "lean" and self.project_dir == tmp_path
            assert theorem == "Conjectures.Demo.Status" and source == proof
            assert allowed_imports == ["ResearchSupport.GRH"]
            return SimpleNamespace(ok=ok, lean_error_digest="failed audit")
        monkeypatch.setattr(Verifier, "check_axioms", audit)
        checked = [*export, "--out", str(path), "--check-axioms", "--lean-project", str(tmp_path),
                   "--l1-sandbox", "none", "--unsafe-host-l1"]
        assert cli.main(checked) == 1 and path.read_text() == "previous"
        ok = True
        assert cli.main(checked) == 0 and path.read_text() == proof
        assert cli.main(["credits", "first", *source, "--json"]) == 0
        payload = json.loads(capsys.readouterr().out)
        assert "alice" in payload["attribution_markdown"]
        assert cli.main(["credits", "first", *source]) == 0
        assert capsys.readouterr().out.rstrip() == payload["attribution_markdown"]


def test_health_roles_and_recent_task_scoped_runs(blackboard):
    blackboard.claim_node("fact", "alice", model_id="gpt-5.4")
    for _ in range(30):
        blackboard.verify_draft("fact", "alice", "by fail")
    blackboard.submit_proof("fact", "alice", "by trivial")
    with live(blackboard) as (base, tokens):
        def get(path, token):
            with urlopen(Request(base + path, headers={"Authorization": "Bearer " + token}), timeout=5) as r:
                return json.load(r)
        for role in tokens:
            assert get("/api/health", tokens[role]) == {"ok": True, "backend": "mock", "verifier_mode": "local",
                                                        "l1_sandbox": "none", "unsafe_host_l1": False,
                                                        "role": role, "roles": [role], "member_id": role + "-one",
                                                        "version": __version__, "tools_fingerprint": tools_fingerprint(role)}
        runs = get("/api/tasks/first/verifications", tokens["prover"])
        assert len(runs) == 30 and all(r["node_id"] == "fact" for r in runs)
        assert runs == sorted(runs, key=lambda r: -r["run_id"])
        assert blackboard.list_verifications("first", 2) == runs[:2]
        assert set(runs[0]) == {"node_id", "run_id", "tier", "backend", "ok", "guard_ok", "duration_ms",
                                "peak_rss_mb", "verifiable_fact", "lean_error_digest"}
        assert runs[0]["ok"] and runs[0]["guard_ok"] and runs[0]["backend"] == "mock"
        assert not runs[1]["ok"] and runs[1]["lean_error_digest"]
        for path, token, code in [("missing", tokens["planner"], 404), ("first", "", 401)]:
            with pytest.raises(HTTPError) as exc:
                get("/api/tasks/" + path + "/verifications", token)
            assert exc.value.code == code


def test_dashboard_dom_integrity():
    class Ids(HTMLParser):
        def __init__(self):
            super().__init__()
            self.ids = []
        def handle_starttag(self, tag, attrs):
            if "id" in dict(attrs):
                self.ids.append(dict(attrs)["id"])
    parser = Ids()
    parser.feed(PAGE)
    assert len(parser.ids) == len(set(parser.ids))
    assert {"identity", "tasks", "counts", "progress", "nodes", "prelude", "runs", "cache",
            "copy-proof", "copy-credits", "download", "client-config", "client-config-section"} <= set(parser.ids)
    assert {"redeem-code", "redeem-member", "redeem-submit", "redeem-token", "redeem-result",
            "admin-invites-panel", "invite-role", "invite-member", "admin-command"} <= set(parser.ids)
    for sink in ("sessionStorage", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in PAGE
    assert "localStorage.getItem(tokenStorageKey)" in PAGE
    assert "localStorage.setItem(tokenStorageKey, JSON.stringify(" in PAGE
    assert "window.addEventListener('storage'" in PAGE
    assert "tokenCookie" not in PAGE
    for required in ("role === 'planner'", "n.status === 'LEASED'", "'/guidance'", "'/release'",
                     "'/verifications'", "navigator.clipboard.writeText", "URL.createObjectURL",
                     "document.createElement", "textContent", "tick", "n.depends_on"):
        assert required in PAGE

    prompt = PAGE.split("const lines = [", 1)[1].split("el('agent-prompt').textContent", 1)[0]
    assert all(cmd not in prompt for cmd in ("codex mcp add", "claude mcp add-json", "pip install"))
    for phrase in ("Planner 元认知层", "[meta]", "get_metacognition_report", "list_failure_history",
                   "预测覆盖率", "STATEMENT_FALSE", "replan_node 的 rationale"):
        assert phrase in prompt, phrase
    assert "--disallowedTools" in PAGE and "ProofMesh.git@v2.12.0" in PAGE
    assert CLI_INSTALL in PAGE
    assert CLI_INSTALL.startswith("python3 -m pip install --no-deps ")
    docs = Path(__file__).resolve().parents[1] / "docs"
    title = "【研究型 Planner 通用调度提示词】"
    guide = (docs / "ROLE_GUIDES.md").read_text(encoding="utf-8")
    guidance = title + guide.split(title, 1)[1].split("【第 2 步", 1)[0].rstrip()
    planner_prompt = prompt.split("if (planner) {", 1)[1].split("if (PM_METACOGNITION)", 1)[0]
    for line in guidance.splitlines():
        if line:
            assert f"'{line}'" in planner_prompt
    for name in ("ROLE_GUIDES.md", "MEMBER_ONBOARDING.md"):
        assert CLI_INSTALL.replace("python3 ", "python ", 1) in (docs / name).read_text(encoding="utf-8")


def test_dashboard_polling_and_state_guards():
    # A hung request must abort so update() reaches its finally block and polling resumes.
    api = PAGE.split("async function api(path, data) {", 1)[1].split("function plannerButton", 1)[0]
    for required in ("new AbortController()", "options.signal = controller.signal",
                     "controller.abort()", "clearTimeout(timer)"):
        assert required in api
    # Lease countdowns follow the server clock offset instead of the browser clock.
    tick = PAGE.split("function tick() {", 1)[1].split("function routingBadges", 1)[0]
    assert "serverNow()" in tick and "Date.now()" not in tick
    assert "function serverNow()" in PAGE and "serverSync = {epoch: r.server_time" in PAGE
    assert PAGE.count("clockBase = serverSync = null") == 2
    # Expanded failure diagnostics survive a re-render.
    nodes = PAGE.split("function renderNodes(", 1)[1].split("function renderMembers", 1)[0]
    assert "details[open]" in nodes and "d.open = expanded.has(d.dataset.key)" in nodes
    # Leaving the invite tab drops the one-time token, but only after the member confirms.
    navigate = PAGE.split("function navigate(", 1)[1].split("function shellQuote", 1)[0]
    assert "clearRedemption()" in navigate and "confirm(" in navigate
    token_change = PAGE.split("function changeToken(", 1)[1].split("el('auth').onsubmit", 1)[0]
    assert "clearRedemption()" not in token_change and "redeem-code" not in token_change
    redemption = PAGE.split("el('redeem-form').onsubmit", 1)[1].split("el('create-role').onchange", 1)[0]
    assert "authEpoch" not in redemption and "epoch !==" not in redemption
    assert "'/api/cluster/live' + (token ? '' : '?public=1')" in PAGE
    # The generated workspace is an empty directory, never a process-level sandbox.
    assert "不是进程级沙箱" in PAGE and "/tmp/proofmesh-sandbox.XXXXXXXX" in PAGE


def test_dashboard_worker_table_omits_module_inventories(tmp_path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is required to execute the dashboard rendering")
    render = PAGE[PAGE.index("function renderLive(data) {"):PAGE.index("function navigate(")]
    with closing(ProofMeshDB(tmp_path / "board.db")) as db:
        snapshot = ProofMeshService(db, Verifier("mock")).get_cluster_live()
    snapshot["leaderboards"]["verifiers"] = [
        dict(worker_id="legacy-l1", modules={"module": "Bad"}, l2_modules=["L2.Ready"]),
        dict(worker_id="legacy-l2", modules=["L1.Ready"], l2_modules="Wrong"),
        dict(worker_id="legacy-both", modules="Wrong", l2_modules={"module": "Bad"}),
        dict(worker_id="ready", modules=["Std"], l2_modules=["Std", "L2.Ready"]),
    ]
    probe = tmp_path / "worker_table.cjs"
    probe.write_text("""
let lastLive;
const el = () => ({style: {}, replaceChildren() {}, querySelector() { return null; }});
const element = () => ({append() {}});
const renderHostStatus = () => {};
const renderNotes = () => {};
const drawClock = () => {};
const feed = () => {};
const drawTable = (id, headers, rows) => {
  if (['live-workers', 'worker-modules'].includes(id)) console.log(JSON.stringify({headers, rows}));
};
""" + render + "\nrenderLive(" + json.dumps(snapshot) + ");\n", encoding="utf-8")
    run = subprocess.run([node, str(probe)], capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert run.returncode == 0, run.stderr
    table, inventory = map(json.loads, run.stdout.splitlines())
    assert table["headers"][-1] == "平均 ms"
    assert "扩展模块" not in table["headers"]
    assert [row[1] for row in table["rows"]] == ["legacy-l1", "legacy-l2", "legacy-both", "ready"]
    assert all(len(row) == len(table["headers"]) == 9 for row in table["rows"])
    assert inventory["rows"] == [
        ["legacy-l1", "—", "L2.Ready", "—"], ["legacy-l2", "L1.Ready", "—", "—"],
        ["ready", "Std", "Std、L2.Ready", "—"],
    ]


def test_dashboard_post_waits_past_the_polling_deadline(tmp_path):
    """A slow approval must not be aborted: the Host still completes it, so reporting a failure
    and re-enabling the button would invite a duplicate submission. Only reads keep the deadline."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is required to execute the dashboard api() helper")
    source = PAGE.split("async function api(path, data) {", 1)[1].split("function plannerButton", 1)[0]
    probe = tmp_path / "api_probe.cjs"
    probe.write_text(
        "let token = '';\n"
        "const hostBase = 'https://host.example/team';\n"
        "const controllers = [];\n"
        "class AbortController {\n"
        "  constructor() { this.signal = {aborted: false}; controllers.push(this); }\n"
        "  abort() { this.signal.aborted = true; }\n"
        "}\n"
        "let release;\n"
        "const fetch = (path, options) => new Promise((resolve, reject) => {\n"
        "  if (!path.startsWith(hostBase + '/api/')) throw Error('missing Host prefix');\n"
        "  release = () => options.signal && options.signal.aborted\n"
        "    ? reject(Object.assign(new Error('aborted'), {name: 'AbortError'}))\n"
        "    : resolve({ok: true, status: 200, json: async () => ({approved: true})});\n"
        "});\n"
        "globalThis.AbortController = AbortController;\n"
        # Fire the 15 second deadline immediately so the response arrives after it elapsed.
        "globalThis.setTimeout = fn => { fn(); return 0; };\n"
        "globalThis.clearTimeout = () => {};\n"
        "async function api(path, data) {" + source + "\n"
        "(async () => {\n"
        "  const post = api('/api/tasks/t/proposals/p/review', {decision: 'approve'});\n"
        "  release();\n"
        "  const postResult = await post.then(() => 'ok', e => 'fail:' + e.message);\n"
        "  const postControllers = controllers.length;\n"
        "  const read = api('/api/cluster/live');\n"
        "  release();\n"
        "  const readResult = await read.then(() => 'ok', e => 'fail:' + e.message);\n"
        "  console.log(JSON.stringify({postResult, postControllers, readResult,\n"
        "    readControllers: controllers.length - postControllers}));\n"
        "})();\n", encoding="utf-8")
    run = subprocess.run([node, str(probe)], capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert run.returncode == 0, run.stderr
    payload = json.loads(run.stdout)
    # The approval resolves even though the polling deadline already elapsed, and arms no timer.
    assert payload["postResult"] == "ok" and payload["postControllers"] == 0, payload
    # A polling read still aborts, so update() reaches its finally block and polling resumes.
    assert payload["readResult"].startswith("fail:请求超时") and payload["readControllers"] == 1, payload


def test_deploy_templates_are_hardened():
    root = Path(__file__).resolve().parent.parent
    dockerfile = (root / "deploy/Dockerfile.verifier").read_text(encoding="utf-8")
    assert "ARG LEAN_SHA256" in dockerfile and "sha256sum -c" in dockerfile
    ignore = (root / ".dockerignore").read_text(encoding="utf-8")
    for pattern in (".git", "*.sqlite3", ".venv", "__pycache__", ".pytest_cache",
                    "*.token", "members.json", "verifier.json"):
        assert pattern in ignore
    def unit(name):
        return (root / "deploy" / name).read_text(encoding="utf-8")
    coordinator, worker = unit("proofmesh.service.example"), unit("proofmesh-verifier-worker.service.example")
    sandboxed = [line.split("=")[0] for line in worker.splitlines()
                 if line.startswith(("Protect", "RestrictAddressFamilies", "CapabilityBoundingSet"))]
    assert sandboxed and all(key in coordinator for key in sandboxed)
    assert "ReadWritePaths=/var/lib/proofmesh" in coordinator


def test_smoke_test_real_http_and_failure(tmp_path, monkeypatch, capsys):
    assert cli.main(["smoke-test", "--backend", "mock"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 1 and out[0].startswith("PASS mock ") and out[0].endswith("s")
    monkeypatch.setenv("PATH", str(tmp_path))
    assert cli.main(["smoke-test", "--backend", "lean", "--lean-project", str(tmp_path)]) == 1
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 1 and out[0].startswith("FAIL lean ") and "lake" in out[0]


def test_forwarded_entry_points(tmp_path, capsys):
    for command, option in (("serve", "--lease-ttl"), ("import-gap", "--skeleton")):
        with pytest.raises(SystemExit) as exc:
            cli.main([command, "--help"])
        assert exc.value.code == 0 and option in capsys.readouterr().out
    lease = tmp_path / "fixture.json"
    lease.write_text(json.dumps({"gap": {"id": "fixture", "module": "Conjectures.Demo.Gap", "statement": "True"}}))
    args = ["--db", str(tmp_path / "import.db")]
    assert cli.main(["import-gap", str(lease), *args, "--verifier-backend", "mock"]) is None
    assert cli.main(["status", *args]) == 0 and "Conjectures.Demo.Gap" in capsys.readouterr().out
    cmd = [sys.executable, "-m", "proofmesh.cli", "credits", "absent", "--db", str(tmp_path / "missing")]
    run = subprocess.run(cmd, text=True, capture_output=True)
    assert run.returncode == 1 and "does not exist" in run.stderr and not os.path.exists(cmd[-1])
