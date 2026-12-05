"""Replay one fixed 100-member workload against three isolated, temporary boards."""

import json
import math
import sys
import tempfile
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from proofmesh.db import ProofMeshDB
from proofmesh.demo_task import MODULE
from proofmesh.service import ProofMeshService, authenticated_as
from proofmesh.verifier import Verifier

WORKERS = 100
ROUTES = 10
WORKER_BUDGET = 1000
PLANNER_BUDGET = 20000
HANDLING_SECONDS = 4
READ_REPLY_TOKENS = 64
WRITE_TOKENS = 48
DELEGATION_TOKENS = 24


@dataclass(frozen=True)
class Report:
    worker: int
    category: str
    message: str
    obstacle: str | None = None


def event_stream():
    return [
        [Report(i, "checkpoint", f"Checked example {i}") for i in range(WORKERS)],
        [Report(i, "question", f"Can branch {(i + 1) % WORKERS} check example {i}?") for i in range(WORKERS)],
        [
            Report(i, "blocked", f"Branch {i} needs a decision on estimate {i % ROUTES}", f"estimate {i % ROUTES}")
            for i in range(WORKERS)
        ],
    ]


def parallel_wave(pool, callback, rows):
    """Admit all workers to each wave before any of them dispatches."""
    barrier = threading.Barrier(WORKERS, timeout=30)

    def dispatch(row):
        barrier.wait()
        return callback(row)

    return list(pool.map(dispatch, rows))


def replay(mode, waves, path):
    with closing(ProofMeshDB(path)) as db, ThreadPoolExecutor(max_workers=WORKERS) as pool:
        service = ProofMeshService(db, Verifier("mock"))
        with authenticated_as("planner", "lead"):
            service.create_task(module_name=MODULE, frozen_statement="True", task_id="toy", root_node_id="root")
        work_ids = []
        epochs = []
        if mode == "exploration":
            with authenticated_as("admin", "admin"):
                service.update_task_policy("toy", exploration_enabled=True, exploration_active_limit=WORKERS)
            with authenticated_as("planner", "lead"):
                directions = [f"Investigate example {i}" for i in range(WORKERS)]
                for start in range(0, WORKERS, 8):
                    batch = directions[start : start + 8]
                    work_ids.extend(
                        service.delegate_exploration(
                            "toy", "root", "lead:replay", batch
                        )["work_ids"]
                    )

            def take(i):
                member = f"worker{i}"
                with authenticated_as("prover", member):
                    return service.claim_exploration(work_ids[i], member + ":replay", model_id="gpt-5.4")["epoch"]

            epochs = parallel_wave(pool, take, range(WORKERS))

        def post(report):
            i = report.worker
            member = f"worker{i}"
            with authenticated_as("prover", member):
                if mode == "exploration":
                    recipient = work_ids[(i + 1) % WORKERS] if report.category == "question" else None
                    return service.publish_exploration(
                        work_ids[i],
                        member + ":replay",
                        epochs[i],
                        report.message,
                        category=report.category,
                        target_work=recipient,
                        obstacle=report.obstacle,
                    )
                kind = {"blocked": "blocker", "question": "question", "checkpoint": "mathlib_tip"}[report.category]
                return service.post_note("toy", report.message, kind=kind, node_id="root")

        for reports in waves:
            receipts = parallel_wave(pool, post, reports)
            if len(receipts) != WORKERS:
                raise RuntimeError("incomplete wave")
        with db.transaction(write=False) as conn:
            if mode == "exploration":
                stored = conn.execute(
                    "SELECT count(*) FROM exploration_events WHERE kind IN ('checkpoint','question','blocked')"
                ).fetchone()[0]
                questions = conn.execute(
                    "SELECT work_id, target_work FROM exploration_events WHERE kind='question'"
                )
                actual_routes = Counter((row["work_id"], row["target_work"]) for row in questions)
                expected_routes = Counter(zip(work_ids, work_ids[1:] + work_ids[:1]))
                if actual_routes != expected_routes:
                    raise RuntimeError("peer questions must each reach the next branch exactly once")
                deliveries = actual_routes.total()
            else:
                stored = conn.execute("SELECT count(*) FROM task_notes").fetchone()[0]
                deliveries = 0
        decision_keys = {report.obstacle for report in waves[-1]}
        read_results = 0
        if mode == "exploration":
            with authenticated_as("planner", "lead"):
                decisions = service.list_exploration("toy", decisions_only=True, limit=100)["decisions"]
                if len(decisions) != len(decision_keys) or sum(d["reports"] for d in decisions) != WORKERS:
                    raise RuntimeError("persisted decisions do not match submitted obstacles")
                for decision in decisions:
                    did = decision["decision_id"]
                    service.resolve_exploration(did, "lead:replay", f"Use the alternate proof for decision {did}")

            def read_result(i):
                expected = receipts[i]["decision_id"]
                with authenticated_as("prover", f"worker{i}"):
                    result, = service.list_exploration(work_id=work_ids[i])["results"]
                if (result["decision_id"] != expected or result["resolved_by"] != "lead"
                        or result["resolution"].splitlines()[1] != f"Use the alternate proof for decision {expected}"):
                    raise RuntimeError(f"branch {i} received the wrong decision")
                return 1

            read_results = sum(parallel_wave(pool, read_result, range(WORKERS)))
            if read_results != WORKERS:
                raise RuntimeError("some reporting branches did not receive the decision")
        else:
            decisions = []
        if stored != sum(map(len, waves)) or deliveries != (WORKERS if mode == "exploration" else 0):
            raise RuntimeError("report persistence or peer delivery mismatch")
        result = dict(
            stored_reports=stored,
            routed_peer_questions=deliveries,
            stored_decisions=len(decisions),
            branches_reading_decision=read_results,
            formal_nodes=len(service.get_task_overview("toy")["nodes"]),
        )
        return {"observed_board": result, "synthetic_model": queue_metrics(mode, waves)}


def queue_metrics(mode, waves):
    """A single FIFO planner. Each answer to an obstacle becomes public to all waiters."""
    seen = set()
    first_answer = {}
    available = 0
    interruptions = 0
    for arrival, reports in enumerate(waves):
        for report in reports:
            if report.category == "checkpoint" or (mode == "exploration" and report.category == "question"):
                continue
            if mode != "ordinary" and report.obstacle in seen:
                continue
            if report.obstacle:
                seen.add(report.obstacle)
            available = max(arrival, available) + HANDLING_SECONDS
            interruptions += 1
            if report.obstacle:
                first_answer.setdefault(report.obstacle, available)
    blocked_at = len(waves) - 1
    key_delays = sorted(t - blocked_at for t in first_answer.values())
    prover_delays = [first_answer[r.obstacle] - blocked_at for r in waves[-1]]
    authored = sum(map(len, waves)) * WRITE_TOKENS
    # The same reporters perform the same work. Exploration also charges peer replies and delegation.
    planner = interruptions * READ_REPLY_TOKENS
    researcher = 0
    prover = authored
    if mode == "exploration":
        planner += WORKERS * DELEGATION_TOKENS
        researcher = authored + WORKERS * READ_REPLY_TOKENS
        prover = 0
    if planner > PLANNER_BUDGET or (researcher + prover) / WORKERS > WORKER_BUDGET:
        raise RuntimeError("synthetic budget exceeded")
    return dict(
        main_planner_interruptions=interruptions,
        decision_p95_wait_s=key_delays[math.ceil(0.95 * len(key_delays)) - 1],
        prover_total_wait_s=sum(prover_delays),
        prover_mean_wait_s=sum(prover_delays) / WORKERS,
        planner_tokens=planner,
        researcher_tokens=researcher,
        planner_and_researcher_tokens=planner + researcher,
        all_role_tokens=planner + researcher + prover,
    )


def main():
    waves = event_stream()
    with tempfile.TemporaryDirectory(prefix="proofmesh-exploration-replay-") as tmp:
        results = {
            mode: replay(mode, waves, Path(tmp) / f"{mode}.db")
            for mode in ("ordinary", "dedup_only", "exploration")
        }
    print(
        json.dumps(
            {
                "workload": {
                    "workers": WORKERS,
                    "barrier_threads": WORKERS,
                    "reports_per_worker": len(waves),
                    "distinct_obstacles": ROUTES,
                    "arrivals_s": list(range(len(waves))),
                },
                "shared_synthetic_assumptions": {
                    "per_worker_token_budget": WORKER_BUDGET,
                    "planner_token_budget": PLANNER_BUDGET,
                    "planner_seconds_per_notification": HANDLING_SECONDS,
                    "write_tokens": WRITE_TOKENS,
                    "read_reply_tokens": READ_REPLY_TOKENS,
                    "delegation_tokens_per_order": DELEGATION_TOKENS,
                },
                "llm_calls": 0,
                "measured_model_tokens": None,
                "measured_human_hours": None,
                "expert_route_quality": "not assessed",
                "results": results,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
