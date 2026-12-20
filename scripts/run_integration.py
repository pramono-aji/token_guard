"""Run pytest in a disposable Compose project. Arguments are passed to pytest."""

import base64
import os
from pathlib import Path
import secrets
import subprocess
import sys


def main():
    root = Path(__file__).resolve().parent.parent
    project = f"token-guard-it-{secrets.token_hex(6)}"
    key = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        check=True, capture_output=True,
    ).stdout
    env = {
        **os.environ,
        "INTEGRATION_SIGNING_KEY_B64": base64.b64encode(key).decode("ascii"),
        "INTEGRATION_SESSION_KEY_B64": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        "INTEGRATION_REFRESH_RETRY_KEY_B64": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        "INTEGRATION_PAIRWISE_SUBJECT_KEY_B64": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
    }
    compose = [
        "docker", "compose", "--env-file", os.devnull, "-p", project,
        "-f", str(root / "tests" / "compose.integration.yaml"),
    ]

    def run(*args):
        return subprocess.run([*compose, *args], cwd=root, env=env, check=False).returncode

    cleanup = 0
    try:
        status = run("up", "--build", "-d", "--wait", "--wait-timeout", "90",
                     "token-guard", "orders-api", "billing-api", "demo-client")
        if status == 0:
            status = run("run", "--build", "--rm", "--no-deps", "-T", "pytest",
                         "python", "-m", "pytest", "-q", *sys.argv[1:])
        else:
            run("logs", "oauth-client-seed", "token-guard")
    finally:
        cleanup = run("down", "--volumes")
    return status or cleanup


if __name__ == "__main__":
    sys.exit(main())
