"""Research grants bind to existing participants and expire for every caller."""

from types import SimpleNamespace

import pytest

from proofmesh import exploration
from proofmesh.service import authenticated_as
from suite_helpers import mock_service
from test_exploration import claim, orders, setup_task
from test_mcp_and_merger import rpc
from test_v02_ops import team_server
from test_v03_planner_and_flex import call, success
from test_v20a_multi_planner_dispatch import roster
from test_v23_invites_and_hot_tokens import request


def test_formal_grantee_registration(tmp_path):
    keys, tokens = roster(lead="planner", admin="admin", alice="prover", check="trusted_verifier")
    with mock_service(tmp_path / "board.db") as svc, team_server(svc, tokens) as base:
        setup_task(svc)
        invite = svc.create_invite(max_uses=3)
        revoked = svc.redeem_invite(invite["code"], "retired")
        svc.revoke_member_token(revoked["token_id"])
        svc.redeem_invite(invite["code"], "draft", roles=["verifier"])
        for member in ("future", "retired", "draft", "check"):
            with pytest.raises(ValueError, match="registered participant"):
                orders(svc, ["Formal"], assigned_to=member, operations=["guide"])
        (open_order,) = orders(svc, ["Open"])
        with svc.db.transaction(write=False) as conn:
            assert conn.execute("SELECT COUNT(*) FROM explorations").fetchone()[0] == 1
        worker = svc.redeem_invite(invite["code"], "future")
        success(base, worker["token"], "claim_exploration", work_id=open_order, agent_id="future:agent", model_id="gpt-5.4")
        for member in ("lead", "admin", "alice", "future"):
            (wid,) = orders(svc, ["Formal " + member], assigned_to=member, operations=["guide"])
            success(base, worker["token"] if member == "future" else keys[member],
                    "claim_exploration", work_id=wid, agent_id=member + ":formal", model_id="gpt-5.4")


@pytest.mark.parametrize("claim_before_revocation", [False, True])
def test_revoked_formal_assignment_can_be_replaced_by_ordinary_work(tmp_path, claim_before_revocation):
    keys, members = roster(lead="planner", bob="prover")
    with mock_service(tmp_path / "board.db") as svc, team_server(svc, members) as base:
        setup_task(svc)
        alice = svc.redeem_invite(svc.create_invite()["code"], "alice")
        direction = ["Estimate the error"]
        old, = orders(svc, direction, assigned_to="alice", operations=["guide"])
        with pytest.raises(ValueError, match="duplicate research direction"):
            orders(svc, direction, assigned_to="bob", operations=[])
        if claim_before_revocation:
            lease = success(base, alice["token"], "claim_exploration", work_id=old, agent_id="alice:agent", model_id="gpt-5.4")
        svc.revoke_member_token(alice["token_id"])
        new, = orders(svc, direction, assigned_to="bob", operations=[])
        assert new != old and orders(svc, direction, assigned_to="bob") == [new]
        with authenticated_as("planner", "lead"):
            assert svc.list_exploration(work_id=old)["orders"][0]["status"] == "GRANT_EXPIRED"
        fresh = success(base, keys["bob"], "claim_exploration", work_id=new, agent_id="bob:agent", model_id="gpt-5.4")
        denied = call(base, keys["bob"], "guide_exploration_node", work_id=new, agent_id="bob:agent",
                      epoch=fresh["epoch"], node_id="toyRoot", version=1, guidance="Change route")
        assert denied["error"]["code"] == -32003
        assert request(base, "/mcp", rpc("tools/list"), alice["token"])[0] == 401
        with pytest.raises(ValueError, match="registered participant"):
            claim(svc, "alice", old)
        if claim_before_revocation:
            assert request(base, "/mcp", rpc("tools/list"), lease["delegation_token"])[0] == 401
            with authenticated_as("prover", "alice"), pytest.raises(PermissionError, match="membership"):
                svc.renew_exploration(old, "alice:agent", lease["epoch"])


@pytest.mark.parametrize("replacement", [{"assigned_to": "bob"}, {}], ids=["named", "public"])
def test_claimed_ordinary_order_can_be_reassigned_after_revocation(tmp_path, replacement):
    keys, members = roster(lead="planner", admin="admin", bob="prover")
    with mock_service(tmp_path / "board.db") as svc, team_server(svc, members) as base:
        setup_task(svc)
        alice = svc.redeem_invite(svc.create_invite()["code"], "alice")
        direction = dict(task_id="toy", node_id="toyRoot", agent_id="lead:main", directions=["Estimate the error"])
        old, = success(base, keys["lead"], "delegate_exploration", **direction, assigned_to="alice")["work_ids"]
        lease = success(base, alice["token"], "claim_exploration", work_id=old, agent_id="alice:agent", model_id="gpt-5.4")
        success(base, alice["token"], "publish_exploration", work_id=old, agent_id="alice:agent",
                epoch=lease["epoch"], content="Partial estimate", tokens_used=7)
        assert request(base, f"/api/admin/tokens/{alice['token_id']}/revoke", {}, keys["admin"])[0] == 200
        before = success(base, keys["lead"], "list_exploration", work_id=old)
        order, = before["orders"]
        assert (order["status"], order["epoch"], order["assigned_to"], order["tokens_used"]) == ("OPEN", 1, "alice", 7)

        new, = success(base, keys["lead"], "delegate_exploration", **direction, **replacement)["work_ids"]
        assert new != old
        archived = success(base, keys["lead"], "list_exploration", work_id=old)
        order, = archived["orders"]
        assert (order["status"], order["epoch"], order["assigned_to"], order["tokens_used"]) == ("SUPERSEDED", 1, "alice", 7)
        history = [(e["event_id"], e["kind"], e["tokens_used"]) for e in archived["events"]]
        assert history == [(e["event_id"], e["kind"], e["tokens_used"]) for e in before["events"]]
        assert success(base, keys["bob"], "claim_exploration", work_id=new, agent_id="bob:agent", model_id="gpt-5.4")["work_id"] == new


def test_named_ordinary_assignment_rejects_typo_and_can_correct_legacy_order(tmp_path):
    _, members = roster(lead="planner", bob="prover")
    with mock_service(tmp_path / "board.db") as svc, team_server(svc, members):
        setup_task(svc)
        direction = ["Check the bound"]
        with pytest.raises(ValueError, match="registered participant"):
            orders(svc, direction, assigned_to="bbo")
        with authenticated_as("planner", "lead"):
            assert svc.list_exploration("toy")["orders"] == []
        old, = orders(svc, direction, assigned_to="bob")
        with svc.db.transaction() as conn:
            # Older hosts accepted a misspelled assignee before an ordinary order was claimed.
            conn.execute("UPDATE explorations SET assigned_to='bbo' WHERE work_id=?", (old,))
        new, = orders(svc, direction, assigned_to="bob")
        with authenticated_as("planner", "lead"):
            assert svc.list_exploration(work_id=old)["orders"][0]["status"] == "SUPERSEDED"
        assert new != old and claim(svc, "bob", new)["work_id"] == new


def test_formal_grant_without_registry_and_reused_static_name(tmp_path, monkeypatch):
    monkeypatch.delenv("PROOFMESH_TOKENS", raising=False)
    monkeypatch.delenv("PROOFMESH_TOKENS_FILE", raising=False)
    with mock_service(tmp_path / "board.db") as svc:
        setup_task(svc)
        with pytest.raises(ValueError, match="registered participant"):
            orders(svc, ["Formal"], assigned_to="alice", allow_apply=True)
        _, members = roster(lead="planner", alice="prover")
        with team_server(svc, members):
            (wid,) = orders(svc, ["Formal"], assigned_to="alice", allow_apply=True)
            assert orders(svc, ["Formal"], assigned_to="alice", allow_apply=True) == [wid]
        _, members = roster(lead="planner")
        with team_server(svc, members):
            svc.redeem_invite(svc.create_invite()["code"], "alice")
            with pytest.raises(ValueError, match="registered participant"):
                claim(svc, "alice", wid)
            (fresh,) = orders(svc, ["Formal"], assigned_to="alice", allow_apply=True)
            assert fresh != wid
            with authenticated_as("planner", "lead"):
                assert svc.list_exploration(work_id=wid)["orders"][0]["status"] == "GRANT_EXPIRED"
            assert orders(svc, ["Formal"], assigned_to="alice", allow_apply=True) == [fresh]
            assert claim(svc, "alice", fresh)["work_id"] == fresh


@pytest.mark.parametrize(("original_membership", "new_membership"), [
    ("static", "invited"), ("static", "static"), ("invited", "static"),
])
def test_formal_lease_rechecks_membership_after_member_registration_changes(tmp_path, original_membership, new_membership):
    keys, static_members = roster(lead="planner")
    if original_membership == "static":
        alice_keys, alice_members = roster(alice="prover")
        keys.update(alice_keys)
        static_members.update(alice_members)
    with mock_service(tmp_path / "board.db") as svc:
        with team_server(svc, static_members) as base:
            setup_task(svc)
            if original_membership == "invited":
                original = svc.redeem_invite(svc.create_invite()["code"], "alice")
                keys["alice"] = original["token"]
            options = dict(assigned_to="alice", operations=["guide"])
            wid, = orders(svc, ["Formal"], **options)
            instance = dict(work_id=wid, agent_id="alice:agent")
            lease = success(base, keys["alice"], "claim_exploration", **instance, model_id="gpt-5.4")
            held = dict(**instance, epoch=lease["epoch"])
            guidance = dict(node_id="toyRoot", version=1)
            success(base, lease["delegation_token"], "guide_exploration_node", **held, **guidance, guidance="First plan")
        next_members = {keys["lead"]: static_members[keys["lead"]]}
        if new_membership == "static":
            new_keys, alice_members = roster(alice="prover")
            replacement = new_keys["alice"]
            next_members.update(alice_members)
            # A second valid credential for the same registered operator may use the lease during rotation.
            with team_server(svc, {**static_members, **next_members}) as base:
                success(base, replacement, "renew_exploration", **held)
            if original_membership == "invited":
                svc.revoke_member_token(original["token_id"])
        with team_server(svc, next_members) as base:
            if new_membership == "invited":
                replacement = svc.redeem_invite(svc.create_invite()["code"], "alice")["token"]
            assert request(base, "/mcp", rpc("tools/list"), lease["delegation_token"])[0] == 401
            for tool, extra in [("renew_exploration", {}), ("guide_exploration_node", dict(**guidance, guidance="Second plan"))]:
                response = call(base, replacement, tool, **held, **extra)
                assert response["error"]["code"] == -32003
                assert "membership" in response["error"]["message"]
            root, = svc.get_task_overview("toy")["nodes"]
            assert root["planner_guidance"] == "First plan"
            fresh, = orders(svc, ["Formal"], **options)
            assert fresh != wid
            handoff = call(base, replacement, "publish_exploration", **held, category="handoff", content="Final notes")
            assert handoff["error"]["code"] == -32003
            fresh_lease = success(base, replacement, "claim_exploration", work_id=fresh, agent_id="alice:agent", model_id="gpt-5.4")
            success(base, replacement, "guide_exploration_node", work_id=fresh, agent_id="alice:agent",
                    epoch=fresh_lease["epoch"], **guidance, guidance="Second plan")
            root, = svc.get_task_overview("toy")["nodes"]
            assert root["planner_guidance"] == "Second plan"


def test_static_parent_downgrade_invalidates_scoped_token(tmp_path):
    keys, tokens = roster(lead="planner", alice="prover")
    with mock_service(tmp_path / "board.db") as svc:
        with team_server(svc, tokens) as base:
            setup_task(svc)
            (wid,) = orders(svc, ["Collect evidence"])
            lease = success(base, keys["alice"], "claim_exploration", work_id=wid, agent_id="alice:agent", model_id="gpt-5.4")
        tokens[keys["alice"]]["role"] = "draft_verifier"
        with team_server(svc, tokens) as base:
            assert request(base, "/mcp", rpc("tools/list"), lease["delegation_token"])[0] == 401


@pytest.mark.parametrize("takeover", [False, True])
def test_local_handoff_deadline_survives_renewal_disable_and_takeover(tmp_path, monkeypatch, takeover):
    with mock_service(tmp_path / "board.db") as svc:
        setup_task(svc)
        first, second = orders(svc, ["A", "B"])
        now = 1_000.0
        monkeypatch.setattr(exploration, "time", SimpleNamespace(time=lambda: now))
        svc.db.lease_ttl = 60
        for wid in (first, second):
            assert claim(svc, "alice", wid, token_budget=100)["delegation_token"] is None
        now += 50
        with authenticated_as("prover", "alice"):
            for wid in (first, second):
                deadline = svc.renew_exploration(wid, "alice:agent", 1)["expires_at"]
        if takeover:
            now = deadline + 1
            for wid in (first, second):
                assert claim(svc, "bob", wid)["epoch"] == 2
        else:
            with authenticated_as("admin", "admin"):
                svc.update_task_policy("toy", exploration_enabled=False)
            deadline = now
        with authenticated_as("prover", "alice"):
            now = deadline + exploration.HANDOFF_GRACE_SECONDS - 1
            svc.publish_exploration(first, "alice:agent", 1, "last update", category="handoff")
            now += 1
            with pytest.raises(PermissionError, match="window expired"):
                svc.publish_exploration(second, "alice:agent", 1, "late update", category="handoff")


def test_authenticated_parent_and_child_share_final_handoff_deadline(tmp_path, monkeypatch):
    keys, tokens = roster(lead="planner", alice="prover")
    with mock_service(tmp_path / "board.db") as svc, team_server(svc, tokens) as base:
        setup_task(svc)
        (wid,) = orders(svc, ["Open"])
        lease = success(base, keys["alice"], "claim_exploration", work_id=wid, agent_id="alice:agent", model_id="gpt-5.4")
        args = dict(work_id=wid, agent_id="alice:agent", epoch=1, content="late update", category="handoff")
        now = lease["expires_at"] + exploration.HANDOFF_GRACE_SECONDS
        monkeypatch.setattr(exploration, "time", SimpleNamespace(time=lambda: now))
        assert "error" in call(base, keys["alice"], "publish_exploration", **args)
        assert request(base, "/mcp", rpc("tools/list"), lease["delegation_token"])[0] == 401


def test_revocation_ends_handoff_even_for_same_named_local_operator(tmp_path):
    _, tokens = roster(lead="planner")
    with mock_service(tmp_path / "board.db") as svc, team_server(svc, tokens) as base:
        setup_task(svc)
        (wid,) = orders(svc, ["Open"])
        worker = svc.redeem_invite(svc.create_invite()["code"], "worker")
        lease = success(base, worker["token"], "claim_exploration", work_id=wid, agent_id="worker:agent", model_id="gpt-5.4")
        svc.revoke_member_token(worker["token_id"])
        assert request(base, "/mcp", rpc("tools/list"), lease["delegation_token"])[0] == 401
        with authenticated_as("prover", "worker"), pytest.raises(PermissionError, match="window expired"):
            svc.publish_exploration(wid, "worker:agent", 1, "late update", category="handoff")


@pytest.mark.parametrize("final_report_first", [True, False])
def test_successive_leases_can_each_report_above_legacy_budget(tmp_path, monkeypatch, final_report_first):
    with mock_service(tmp_path / "board.db") as svc:
        setup_task(svc)
        wid, = orders(svc, ["estimate"], token_budget=120)
        now = 1_000.0
        monkeypatch.setattr(exploration, "time", SimpleNamespace(time=lambda: now))
        first = claim(svc, "alice", wid, token_budget=80)
        with authenticated_as("prover", "alice"):
            svc.publish_exploration(wid, "alice:agent", 1, "initial work", tokens_used=20)
        now = first["expires_at"]
        second = claim(svc, "bob", wid, token_budget=41)
        assert second["epoch"] == 2 and second["token_budget"] is None
        reports = [("alice", 1, 160), ("bob", 2, 140)]
        for member, epoch, usage in reports if final_report_first else reversed(reports):
            with authenticated_as("prover", member):
                svc.publish_exploration(wid, member + ":agent", epoch, "finished", category="handoff", tokens_used=usage)
        with authenticated_as("planner", "lead"):
            row, = svc.list_exploration(work_id=wid)["orders"]
            assert row["tokens_used"] == 320 and row["status"] == "OPEN"
        with svc.db.transaction(write=False) as conn:
            assert conn.execute("SELECT status FROM explorations WHERE work_id=?", (wid,)).fetchone()[0] == "OPEN"


def test_outstanding_legacy_reservation_does_not_block_claim(tmp_path, monkeypatch):
    with mock_service(tmp_path / "board.db") as svc:
        setup_task(svc)
        wid, = orders(svc, ["estimate"])
        now = 1_000.0
        monkeypatch.setattr(exploration, "time", SimpleNamespace(time=lambda: now))
        first = claim(svc, "alice", wid)
        with svc.db.transaction() as conn:
            conn.execute("UPDATE explorations SET token_budget=100,claimed_budget=100 WHERE work_id=?", (wid,))
            conn.execute("""UPDATE exploration_events SET content=json_set(content,'$.token_budget',100)
                            WHERE work_id=? AND kind='claimed'""", (wid,))
        now = first["expires_at"]
        assert claim(svc, "bob", wid)["epoch"] == 2


def test_formal_expiry_caps_late_claim_renewal_and_concurrency(tmp_path, monkeypatch):
    _, members = roster(lead="planner", alice="prover")
    with mock_service(tmp_path / "board.db") as svc, team_server(svc, members):
        setup_task(svc, exploration_active_limit=1)
        now = 1_000.0
        monkeypatch.setattr(exploration, "time", SimpleNamespace(time=lambda: now))
        formal, = orders(svc, ["guide"], assigned_to="alice", operations=["guide"], available_minutes=1)
        other, = orders(svc, ["estimate"])
        now += 55
        lease = claim(svc, "alice", formal)
        assert lease["expires_at"] == 1_060
        with svc.db.transaction() as conn:
            assert conn.execute("SELECT deadline FROM explorations WHERE work_id=?", (formal,)).fetchone()[0] == 1_060
            # A lease already stored by an older host can run beyond the grant.
            conn.execute("UPDATE explorations SET expires_at=2000,deadline=2000 WHERE work_id=?", (formal,))
        now += 4
        with authenticated_as("prover", "alice"):
            assert svc.renew_exploration(formal, "alice:agent", 1)["expires_at"] == 1_060
        with svc.db.transaction() as conn:
            conn.execute("UPDATE explorations SET expires_at=2000 WHERE work_id=?", (formal,))
        now += 1
        with authenticated_as("prover", "alice"):
            assert svc.list_exploration(work_id=formal)["orders"][0]["status"] == "GRANT_EXPIRED"
            with pytest.raises(PermissionError, match="grant expired"):
                svc.renew_exploration(formal, "alice:agent", 1)
        assert claim(svc, "bob", other)["epoch"] == 1


def test_legacy_local_lease_keeps_renewed_handoff_deadline(tmp_path, monkeypatch):
    with mock_service(tmp_path / "board.db") as svc:
        setup_task(svc)
        wid, = orders(svc, ["estimate"], token_budget=100)
        now = 1_000.0
        svc.db.lease_ttl = 60
        monkeypatch.setattr(exploration, "time", SimpleNamespace(time=lambda: now))
        claim(svc, "alice", wid, token_budget=70)
        now += 50
        with authenticated_as("prover", "alice"):
            expires = svc.renew_exploration(wid, "alice:agent", 1)["expires_at"]
        # Older hosts did not persist a grant row for local service calls.
        with svc.db.transaction() as conn:
            conn.execute("DELETE FROM exploration_grants WHERE work_id=? AND epoch=1", (wid,))
        now = expires
        assert claim(svc, "bob", wid)["epoch"] == 2
        now = expires + exploration.HANDOFF_GRACE_SECONDS - 1
        with authenticated_as("prover", "alice"):
            svc.publish_exploration(wid, "alice:agent", 1, "final usage", category="handoff", tokens_used=70)
