"""One-shot acceptance test on a fresh GitHub-hosted VM. Never run on a server."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
SERVICE = "wormhole-server"
UNIT = SERVICE + ".service"
ACCOUNT = "wormhole"
STATE = Path("/var/lib/wormhole")
BINARY = Path("/usr/local/bin/wormhole")
RUNTIME = Path("/run/systemd/system") / UNIT
CERTS = Path("/run/wormhole-smoke")
COMPOSE = ROOT / "deployments/docker/docker-compose.yml"
DOCS = ["LICENSE", "NOTICE", "THIRD_PARTY_LICENSES"]
SUDO = ["sudo", "-n"]


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, stdin=None, timeout=60, expected=0, combined=False):
    # Never echo argv, process output, environment files or raw journal messages.
    errors = subprocess.STDOUT if combined else subprocess.PIPE
    result = subprocess.run(args, input=stdin, stdout=subprocess.PIPE, stderr=errors,
                            timeout=timeout, text=True)
    if result.returncode != expected:
        if args[0] == "sudo" and "nsenter" in args:
            raise RuntimeError("isolated network probe failed")
        if args[0] == "sudo":
            raise RuntimeError(f"{args[2]} exit {result.returncode}")
        raise RuntimeError(f"{args[0]} exit {result.returncode}")
    return result.stdout.strip()


def wait_for(predicate, timeout=45):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(1)
    raise RuntimeError("readiness timeout")


def preflight():
    required = {
        "GITHUB_REPOSITORY": "lucientong/wormhole", "GITHUB_REPOSITORY_ID": "1196790806",
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/master",
        "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_ARCH": "X64", "ImageOS": "ubuntu24",
        "GITHUB_RUN_ATTEMPT": "1",
    }
    check(all(os.getenv(k) == v for k, v in required.items()), "unapproved execution context")
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    check(event["repository"]["visibility"] == "public", "public repository required")
    check(os.getuid() != 0 and Path("/proc/1/comm").read_text().strip() == "systemd", "PID 1")
    check(run("git", "rev-parse", "HEAD") == os.environ["GITHUB_SHA"], "dispatch SHA")
    check(not run("git", "status", "--porcelain"), "dirty checkout")
    check(not any(os.getenv(k) for k in ("DOCKER_HOST", "DOCKER_CONTEXT", "BUILDX_BUILDER")),
          "unexpected Docker environment")
    check(run("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
          == "unix:///var/run/docker.sock", "local Docker only")
    run("docker", "compose", "version")
    run(*SUDO, "true")
    for path in [STATE, BINARY, RUNTIME, Path(str(RUNTIME) + ".d"), CERTS]:
        check(not os.path.lexists(path), "pre-existing systemd fixture")
    for database in ["passwd", "group"]:
        run("getent", database, ACCOUNT, expected=2)
    for listing in ["list-unit-files", "list-units"]:
        units = run("systemctl", listing, "--no-legend", "--all", "--plain", "--no-pager")
        check(UNIT not in units.split(), "service already installed")


def run_before(deadline, *args):
    # The default subprocess timeout is longer than these readiness windows.
    remaining = deadline - time.monotonic()
    check(remaining > 0, "readiness timeout")
    return run(*args, timeout=remaining)


def wait_loopback_ready(pid, port, timeout=15):
    check(pid > 1, "missing main process")
    ns = [*SUDO, "nsenter", "--target", str(pid), "--net", "--"]
    expected = {f"127.0.0.1:{p}" for p in (7000, 7001, port)}
    deadline = time.monotonic() + timeout

    def listening():
        # Type=simple can return before the child has entered its private namespace.
        if run_before(deadline, *SUDO, "readlink", f"/proc/{pid}/ns/net") == os.readlink("/proc/self/ns/net"):
            return False
        links = run_before(deadline, *ns, "ip", "-o", "link", "show").splitlines()
        check(len(links) == 1 and links[0].startswith("1: lo:"), "loopback")
        listeners = run_before(deadline, *ns, "ss", "-H", "-ltn").splitlines()
        return len(listeners) == len(expected) and {line.split()[3] for line in listeners} == expected

    wait_for(listening, timeout=timeout)


def probe(home, pid, port, phase, admin):
    ns = [*SUDO, "nsenter", "--target", str(pid), "--net", "--"]
    run(*ns, "setpriv", "--reuid", str(os.getuid()), "--regid", str(os.getgid()),
        "--clear-groups", "--no-new-privs", "python3", "-I", Path(__file__).with_name("probe.py"),
        home, str(port), phase, stdin=admin, timeout=70)
    print(f"PASS {port} {phase}: health, revoked/valid HMAC, audit, TLS tunnel, HTTPS 1 MiB", flush=True)


def check_logs(logs, envfile, tokens):
    values = [line.split("=", 1)[1] for line in envfile.read_text().splitlines()]
    values.extend(json.loads(tokens.read_text()))
    check(all(value not in logs for value in values), "synthetic credential logged")


def process(pid, cap):
    status = run(*SUDO, "cat", f"/proc/{pid}/status")
    fields = dict(line.split(":", 1) for line in status.splitlines())
    uid = int(fields["Uid"].split()[1])
    check(uid > 0 and fields["NoNewPrivs"].strip() == "1", "UID or NoNewPrivs")
    for name in ["CapEff", "CapBnd", "CapAmb"]:
        check(int(fields[name], 16) == cap, name)
    return uid


def compose_fixture(rendered, project, image, envfile):
    # Retain the shipped command, hardening, mounts and healthcheck. Never start
    # the original public port bindings or attach the deployment bridge.
    src = rendered["services"][SERVICE]
    check({int(p["target"]) for p in src["ports"]} == {7000, 8080}, "unexpected published ports")
    check(src["cap_drop"] == ["ALL"] and src["security_opt"] == ["no-new-privileges:true"],
          "Compose hardening")
    check("http://127.0.0.1:7001/health" in src["healthcheck"]["test"], "admin healthcheck")
    mounts = src["volumes"]
    check(len(mounts) == 2 and all(m["type"] == "volume" for m in mounts), "volume types")
    check({m["target"]: m["source"] for m in mounts} ==
          {"/data": "wormhole-data", "/certs": "wormhole-certs"}, "volume paths")
    # Only the two default writable named volumes can be reduced to these fields.
    for mount in mounts:
        options = mount.get("volume") or {}
        check(not mount.get("read_only") and not options.get("nocopy") and not options.get("subpath"),
              "unexpected volume semantics")
    service = {k: src[k] for k in ("cap_drop", "security_opt")}
    service["volumes"] = [{k: m[k] for k in ("type", "source", "target")} for m in mounts]
    health = service["healthcheck"] = src["healthcheck"].copy()
    for key in ("interval", "timeout", "start_period", "start_interval"):
        value = health.get(key)
        if type(value) is int:
            health[key] = f"{value}ns"
    service.update(image=image, network_mode="none", restart="no", pull_policy="never",
                   env_file=[str(envfile)], environment=dict(src["environment"],
                       WORMHOLE_DOMAIN="example.test", WORMHOLE_TLS="true"),
                   command=src["command"] + ["--host=127.0.0.1", "--require-auth",
                                             "--cert=/certs/cert.pem", "--key=/certs/key.pem"])
    return {"name": project, "services": {SERVICE: service},
            "volumes": {m["source"]: {} for m in mounts}}


def docker_test(home, envfile, admin, stack):
    project = "whsmoke" + secrets.token_hex(6)
    image = project + ":local"
    rendered = json.loads(run("docker", "compose", "-f", COMPOSE, "config", "--format", "json"))
    config = home / "compose.json"
    config.write_text(json.dumps(compose_fixture(rendered, project, image, envfile)))
    dc = ["docker", "compose", "--project-name", project, "-f", config]
    check(not run("docker", "volume", "ls", "-q", "--filter", "name=" + project), "volume collision")
    check(not run("docker", "image", "ls", "-q", image), "image collision")

    def confirm_removed():
        for kind in ["volume", "container", "image"]:
            entries = run("docker", kind, "ls", *([] if kind == "volume" else ["-a"]))
            check(project not in entries, "leftover Docker " + kind)

    stack.callback(confirm_removed)
    print("Building deployment image locally", flush=True)
    run("docker", "buildx", "build", "--builder", "default", "--load", "--tag", image, "-f", COMPOSE.parent / "Dockerfile",
        ROOT, timeout=510)
    stack.callback(run, "docker", "image", "rm", image)
    stack.callback(run, *dc, "down", "--volumes", "--remove-orphans")
    run(*dc, "create", "--no-build", "--pull", "never")
    cid = run(*dc, "ps", "--all", "--quiet", SERVICE)
    check(len(cid) >= 12 and cid.isalnum(), "expected one container")

    def inspect():
        return json.loads(run("docker", "inspect", cid))[0]

    meta = inspect()
    host = meta["HostConfig"]
    check(host["NetworkMode"] == "none" and not host["PortBindings"] and not host["PublishAllPorts"],
          "no host mappings allowed, including 7001")
    check(not host["Privileged"] and not host["CapAdd"] and meta["Config"]["User"] == ACCOUNT,
          "container hardening")
    run("docker", "cp", cid + ":/usr/local/bin/wormhole", home / "wormhole")
    info = run("go", "version", "-m", home / "wormhole")
    check("go1.26.12" in info and all(flag in info for flag in
          ["CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64"]), "image build metadata")

    print("PASS local CGO=0 build, isolated Compose container, no host ports", flush=True)

    def write_cert(name, data):
        run(*dc, "run", "--rm", "--no-deps", "--pull", "never", "-T", "--entrypoint",
            "/bin/sh", SERVICE, "-c", 'umask 077; cat > "/certs/$1"', "sh", name, stdin=data)

    write_cert("key.pem", (home / "key.pem").read_text())
    for attempt, bad in enumerate([None, "invalid PEM"], 1):
        if bad:
            write_cert("cert.pem", bad)
        run("docker", "start", cid)
        check(run("docker", "wait", cid, timeout=15) == "1", "bad TLS exit")
        logs = run("docker", "logs", cid, combined=True)
        check(logs.count("Invalid server TLS configuration") == attempt and "Server started successfully" not in logs,
              "bad TLS startup")
    print("PASS Docker missing and invalid certificates rejected", flush=True)
    write_cert("cert.pem", (home / "cert.pem").read_text())
    previous_pid = 0
    for phase in ("seed", "verify"):
        run(*dc, "start" if phase == "seed" else "restart", SERVICE)
        wait_for(lambda: inspect()["State"]["Health"]["Status"] == "healthy", timeout=90)
        pid = inspect()["State"]["Pid"]
        check(pid > 1 and pid != previous_pid, "Compose restart")
        previous_pid = pid
        uid = process(pid, 0)
        for path in ["/data", "/certs"]:
            check(run("docker", "exec", cid, "stat", "-c", "%u:%a", path) == f"{uid}:700", path)
        for doc in DOCS:
            path = "/usr/share/doc/wormhole/" + doc
            check(run("docker", "exec", cid, "stat", "-c", "%a", path) == "444", doc)
            digest = run("docker", "exec", cid, "sha256sum", path).split()[0]
            check(digest == hashlib.sha256((ROOT / doc).read_bytes()).hexdigest(), doc)
        wait_loopback_ready(pid, 8080, timeout=10)
        probe(home, pid, 8080, phase, admin)
        for db in ("wormhole.db", "audit.db"):
            run("docker", "exec", cid, "test", "-s", "/data/" + db)
    run(*dc, "stop")
    check_logs(run("docker", "logs", cid, combined=True), envfile, home / "tokens-8080")
    print("PASS Docker UID, caps, health, documents, volumes, restart and TLS failures", flush=True)


def prop(name):
    return run("systemctl", "show", UNIT, "--property", name, "--value")


def drop_in(unit):
    # Keep the original ExecStart arguments, including 443 and SQLite paths.
    command = unit.replace("\\\n", " ").split("\nExecStart=", 1)[1].splitlines()[0]
    check(command.startswith(str(BINARY) + " server "), "unexpected service command")
    return f"""[Service]
PrivateNetwork=yes
Restart=no
Environment=WORMHOLE_DOMAIN=example.test
Environment=WORMHOLE_TLS_EMAIL=
EnvironmentFile={CERTS}/server.env
ExecStart=
ExecStart={command} --host=127.0.0.1 --require-auth --cert={CERTS}/cert.pem --key={CERTS}/key.pem
"""


def check_service(pid):
    expected = {
        "User": ACCOUNT, "Group": ACCOUNT, "StateDirectory": ACCOUNT, "StateDirectoryMode": "0700",
        "ProtectSystem": "strict", "ProtectHome": "yes", "PrivateTmp": "yes", "PrivateDevices": "yes",
        "PrivateNetwork": "yes", "NoNewPrivileges": "yes", "ProtectKernelTunables": "yes",
        "ProtectKernelModules": "yes", "ProtectControlGroups": "yes", "RestrictSUIDSGID": "yes",
        "RestrictNamespaces": "yes", "CapabilityBoundingSet": "cap_net_bind_service",
        "AmbientCapabilities": "cap_net_bind_service", "ReadWritePaths": str(STATE),
    }
    for key, value in expected.items():
        check(prop(key) == value, "systemd " + key)
    uid = process(pid, 1 << 10)  # CAP_NET_BIND_SERVICE
    check(uid == int(run("id", "-u", ACCOUNT)), "service identity")
    check(run(*SUDO, "stat", "-c", "%u:%a", STATE) == f"{uid}:700", "state permissions")
    for path, required in [(STATE, "rw"), ("/etc", "ro")]:
        opts = run(*SUDO, "findmnt", "--task", str(pid), "--target", path, "-no", "VFS-OPTIONS")
        check(required in opts.split(","), "mount protection " + str(path))


def delete_group():
    # userdel may already have removed the matching user-private group.
    if subprocess.run(["getent", "group", ACCOUNT], stdout=subprocess.DEVNULL).returncode == 0:
        run(*SUDO, "groupdel", ACCOUNT)


def wait_invalid_tls_journal(attempt):
    deadline = time.monotonic() + 10

    def logged():
        run_before(deadline, *SUDO, "journalctl", "--sync")
        logs = run_before(deadline, *SUDO, "journalctl", "-b", "-u", UNIT, "--no-pager", "-o", "cat")
        count = logs.count("Invalid server TLS configuration")
        check("Server started successfully" not in logs and count <= attempt, "invalid TLS journal")
        return count == attempt

    wait_for(logged, timeout=10)


def systemd_test(home, envfile, admin, stack):
    original = ROOT / "deployments/systemd" / UNIT
    drop = Path(str(RUNTIME) + ".d")
    ctl = [*SUDO, "systemctl"]
    run(*SUDO, "groupadd", "--system", ACCOUNT)
    stack.callback(delete_group)
    run(*SUDO, "useradd", "--system", "--no-create-home", "--gid", ACCOUNT,
        "--home-dir", STATE, "--shell", "/usr/sbin/nologin", ACCOUNT)
    stack.callback(run, *SUDO, "userdel", ACCOUNT)
    run(*SUDO, "install", "-m755", home / "wormhole", BINARY)
    stack.callback(run, *SUDO, "unlink", BINARY)
    run(*SUDO, "systemd-analyze", "verify", original)
    print("PASS original systemd unit verification", flush=True)
    run(*SUDO, "mkdir", "-m755", CERTS)
    stack.callback(run, *SUDO, "rmdir", CERTS)
    for name, src in [("server.env", envfile), ("key.pem", home / "key.pem")]:
        run(*SUDO, "install", "-m640" if name == "key.pem" else "-m600", "-g", ACCOUNT, src, CERTS / name)
        stack.callback(run, *SUDO, "unlink", CERTS / name)
    override = home / "smoke.conf"
    override.write_text(drop_in(original.read_text()))
    stack.callback(run, *ctl, "daemon-reload")
    run(*SUDO, "mkdir", "-m755", drop)
    stack.callback(run, *SUDO, "rmdir", drop)
    run(*SUDO, "install", "-m644", override, drop / "smoke.conf")
    stack.callback(run, *SUDO, "unlink", drop / "smoke.conf")
    run(*SUDO, "install", "-m644", original, RUNTIME)
    stack.callback(run, *SUDO, "unlink", RUNTIME)
    run(*ctl, "daemon-reload")
    run(*SUDO, "systemd-analyze", "verify", RUNTIME)
    check(prop("PrivateNetwork") == "yes" and prop("Restart") == "no", "runtime override")
    check(prop("FragmentPath") == str(RUNTIME) and prop("DropInPaths") == str(drop / "smoke.conf"),
          "unexpected service unit or overrides")

    def stop_and_clean():
        run(*ctl, "stop", UNIT)
        if prop("ActiveState") == "failed":
            run(*ctl, "reset-failed", UNIT)
        run(*ctl, "clean", "--what=state", UNIT)

    stack.callback(stop_and_clean)
    for attempt, bad in enumerate([False, True], 1):
        if bad:
            invalid = home / "bad.pem"
            invalid.write_text("invalid PEM")
            run(*SUDO, "install", "-m644", invalid, CERTS / "cert.pem")
            stack.callback(run, *SUDO, "unlink", CERTS / "cert.pem")
        run(*ctl, "start", UNIT)
        wait_for(lambda: prop("ActiveState") == "failed")
        check(prop("ExecMainStatus") == "1" and prop("MainPID") == "0", "invalid TLS status")
        wait_invalid_tls_journal(attempt)
        run(*ctl, "reset-failed", UNIT)
    print("PASS systemd missing and invalid certificates rejected", flush=True)
    run(*SUDO, "install", "-m644", home / "cert.pem", CERTS / "cert.pem")
    previous_pid = 0
    for phase in ("seed", "verify"):
        run(*ctl, "start" if phase == "seed" else "restart", UNIT)
        pid = int(prop("MainPID"))
        check(pid > 1 and pid != previous_pid, "systemd restart")
        previous_pid = pid
        wait_loopback_ready(pid, 443)
        check(int(prop("MainPID")) == pid, "systemd PID changed before confinement checks")
        check_service(pid)
        check(int(prop("MainPID")) == pid, "systemd PID changed before probe")
        probe(home, pid, 443, phase, admin)
        for db in ("wormhole.db", "audit.db"):
            run(*SUDO, "test", "-s", STATE / db)
    run(*ctl, "stop", UNIT)
    check(prop("MainPID") == "0" and prop("ActiveState") == "inactive", "systemd stop")
    run(*SUDO, "journalctl", "--sync")
    check_logs(run(*SUDO, "journalctl", "-b", "-u", UNIT, "--no-pager", "-o", "cat"),
               envfile, home / "tokens-443")
    print("PASS systemd verification, confinement, state, restart, TLS failures and stop", flush=True)


def main():
    os.environ["GOTOOLCHAIN"] = "local"
    preflight()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as tmp:
        home = Path(tmp)
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", home / "key.pem", "-out", home / "cert.pem")
        for test in [docker_test, systemd_test]:
            admin = secrets.token_hex(32)
            envfile = home / "server.env"
            envfile.write_text(f"WORMHOLE_ADMIN_TOKEN={admin}\nWORMHOLE_AUTH_SECRET={secrets.token_hex(32)}\n")
            with ExitStack() as stack:
                test(home, envfile, admin, stack)
    preflight()
    print("PASS teardown", flush=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(124))
    main()
