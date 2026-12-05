"""The isolated research client receives exactly the selected frozen Lean context."""

from proofmesh.service import authenticated_as
from suite_helpers import mock_service
from test_skeleton import real_service
from test_v02_ops import team_server
from test_v03_planner_and_flex import call, success
from test_v20a_multi_planner_dispatch import roster, task


def test_scoped_dag_context_matches_formal_claim_and_compiles(real_service):
    svc = real_service
    keys, tokens = roster(lead="planner", admin="admin", alice="prover", bob="prover")
    statement = "ProofMesh.Shared.base = 4"
    shared = "def base : Nat := 4"
    with team_server(svc, tokens) as base:
        success(base, keys["lead"], "create_task", **task(
            "toy", imports=["Init"], shared_prelude=shared, allowed_imports=["Init.Data.Nat.Basic", "Std"],
            child_specs=[
                {"node_id": "basis", "statement": statement, "imports": ["Init.Data.Nat.Basic"]},
                {"node_id": "branch", "statement": statement, "depends_on": ["basis"]},
                {"node_id": "hidden", "statement": "17 = 17"},
            ], glue_proof="by trivial"))
        success(base, keys["lead"], "create_task", **task("other"))
        success(base, keys["admin"], "update_task_policy", task_id="toy", exploration_enabled=True)
        wid, alternate = success(base, keys["lead"], "delegate_exploration", task_id="toy", node_id="branch",
                                 agent_id="lead", directions=["use the hypothesis", "second approach"])["work_ids"]
        lease = success(base, keys["alice"], "claim_exploration", work_id=wid, agent_id="alice:agent", model_id="gpt-5.4")
        scoped = lease["delegation_token"]
        args = dict(work_id=wid, epoch=lease["epoch"], agent_id="alice:agent")
        context = success(base, scoped, "read_exploration_context", **args)
        target = context["target"]
        assert target["shared_prelude"] == shared
        assert target["imports"] == ["Init", "Init.Data.Nat.Basic"]
        assert target["allowed_imports"] == ["Init", "Init.Data.Nat.Basic", "Std"]
        assert target["depends_on"] == ["basis"]
        assert [(dep["node_id"], dep["statement"]) for dep in target["dependencies"]] == [("basis", statement)]
        assert target["signature"] == f"theorem goal (basis : ({statement})) : {statement}"
        assert statement in target["template"] and shared in target["template"]
        assert "hidden" not in str(context) and "17 = 17" not in str(context)
        assert context["targets"] == [{"node_id": "branch", "parent_node_id": None, "status": "OPEN", "version": 1}]
        for inaccessible in ("basis", "toyRoot", "hidden", "otherRoot", "unknown"):
            assert call(base, scoped, "read_exploration_context", **args, node_id=inaccessible)["error"]["code"] == -32003
        assert call(base, scoped, "read_exploration_context", **dict(args, work_id=alternate))["error"]["code"] == -32003
        assert call(base, keys["bob"], "read_exploration_context", **dict(args, agent_id="bob"))["error"]["code"] == -32003

        formal = success(base, keys["bob"], "claim_node", node_id="branch", agent_id="bob", model_id="gpt-5.4")
        assert formal["lease_epoch"] == 1 and all(formal[key] == target[key] for key in target)
        result = success(base, scoped, "check_exploration", **args, strict=True, proof_body="by exact basis")
        assert result["lean_verified"]
        with svc.db.transaction() as conn:
            conn.execute("UPDATE explorations SET expires_at=0 WHERE work_id=?", (wid,))
        assert call(base, scoped, "read_exploration_context", **args)["error"]["code"] == -32003
        assert call(base, keys["alice"], "read_exploration_context", **args)["error"]["code"] == -32003


def test_context_pages_live_descendants_without_other_branch_or_proof_sources(tmp_path):
    with mock_service(tmp_path / "scoped.db") as svc:
        with authenticated_as("planner", "lead"):
            svc.create_task(**task("toy", 2))
            svc.replan_node("toy0", child_specs=[{"node_id": "leaf", "statement": "7 = 7"},
                                                {"node_id": "side", "statement": "True"}],
                            glue_proof="by exact side")
        with authenticated_as("admin", "admin"):
            svc.update_task_policy("toy", exploration_enabled=True)
        with authenticated_as("planner", "lead"):
            wid, = svc.delegate_exploration("toy", "toy0", "lead", ["inspect children"])["work_ids"]
        with authenticated_as("prover", "alice"):
            epoch = svc.claim_exploration(wid, "alice", model_id="gpt-5.4")["epoch"]
            read = svc.read_exploration_context
            first = read(wid, "alice", epoch, limit=1)
            cursor = first["next_after_node_id"]
            assert first["target"]["version"] == 2 and cursor == "leaf"
            assert "7 = 7" not in str(first) and "by exact side" not in str(first)
            second = read(wid, "alice", epoch, node_id=cursor, after_node_id=cursor, limit=2)
            assert second["target"]["statement"] == "7 = 7"
            assert second["next_after_node_id"] is None
            assert second["targets"] == [
                {"node_id": "side", "parent_node_id": "toy0", "status": "OPEN", "version": 1},
                {"node_id": "toy0", "parent_node_id": None, "status": "DECOMPOSED", "version": 2},
            ]
