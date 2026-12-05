"""Validate and probe disposable Docker environments for remote Lean workers."""

import json
import subprocess
import tempfile

from .admission import IMAGE, PROJECT_REVISION, parse_probes
from .verifier import _sandbox_timeouts, docker_task_volume


_IDENTITY_PROBE = """
set -eu
test "$(id -u)" -ne 0
test ! -w .
test ! -S /var/run/docker.sock
test "$(cat lean-toolchain)" = "$1"
test "$(sha256sum lake-manifest.json | cut -d' ' -f1)" = "$2"
test "$(lake env lean --short-version)" = "${1##*:v}"
"""


def run_container(image, args, *, timeout, memory, cpus, mounts=(), overlays=()):
    if not isinstance(image, str) or not IMAGE.fullmatch(image):
        raise ValueError("Verifier images must use an approved SHA-256 digest")
    inner, kill_after, outer = _sandbox_timeouts(timeout)
    command = ["docker", "run", "--rm", "--pull=never", "--network", "none", "--read-only",
               "--pids-limit", "128", "--cpus", str(cpus), "--memory", memory, "--memory-swap", memory,
               "--ulimit", "fsize=268435456:268435456", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--user", "1000:1000", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=256m"]
    for host, guest, readonly in mounts:
        command.extend(docker_task_volume(host, guest, readonly=readonly))
    for host, guest in overlays:
        command.extend(docker_task_volume(host, guest, readonly=True, shared=True))
    command.extend((image, "timeout", f"--kill-after={kill_after}", str(inner), *args))
    with tempfile.TemporaryFile() as log:
        result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=outer, check=False)
        if result.returncode:
            log.seek(0)
            diagnostic = log.read(1024).decode("utf-8", errors="replace").strip()
            raise ValueError(f"Verifier container failed (exit {result.returncode}): {diagnostic}")


def verify_image_baseline(verifier, image, baseline):
    if not isinstance(image, str) or not IMAGE.fullmatch(image):
        raise ValueError("admission requires a Docker sandbox and an approved digest")
    inspect = ["docker", "image", "inspect", image]
    result = subprocess.run(inspect, capture_output=True, timeout=15, check=False)
    if result.returncode:
        subprocess.run(["docker", "pull", image], timeout=1800, check=True)
        result = subprocess.run(inspect, capture_output=True, timeout=15, check=True)
    metadata, = json.loads(result.stdout)
    label = (metadata["Config"].get("Labels") or {}).get("org.opencontainers.image.revision")
    image_digest = image.partition("@")[2]
    revision = baseline.get(PROJECT_REVISION) or baseline["goldbach_commit"]
    if label != revision or not any(
            ref.partition("@")[2] == image_digest for ref in metadata.get("RepoDigests", [])):
        raise ValueError("container digest or revision does not match the pinned baseline")
    run_container(image, ["sh", "-c", _IDENTITY_PROBE, "proofmesh-probe", baseline["lean_toolchain"],
                    baseline["lake_manifest_sha256"]], timeout=30, memory=verifier.l1_memory_limit,
            cpus=verifier.l1_cpus)


def compile_probes(verifier, probes):
    signature = "theorem proofMeshAdmission : True"
    for name, imports in probes.items():
        source = "".join(f"import {module}\n" for module in imports) + signature + " := by trivial\n"
        result = verifier.verify(source, signature, allow_sorry=True, allowed_imports=imports)
        if not result.ok or not result.compiler_checked:
            raise ValueError(f"{name} compilation probe failed: {result.lean_error_digest}")
    return dict.fromkeys(probes, True)


def probe_custom_environment(verifier, baseline, probes):
    if verifier.active_sandbox != "docker":
        raise ValueError("admission requires a Docker sandbox")
    probes = parse_probes(probes)
    verify_image_baseline(verifier, verifier.l1_image, baseline)
    return compile_probes(verifier, probes)
