import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "sdks" / "python"))

from elyvienne import ElyvienneClient, ElyvienneError, install_import_hook  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def api_req(url: str, method: str, payload: dict, token: str) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode())


class PythonSdkE2ETest(unittest.TestCase):
    def test_in_memory_import_hook_and_sse_revocation(self) -> None:
        cli = str(REPO_ROOT / "target" / "debug" / "elyvienne")
        core_bin = str(REPO_ROOT / "target" / "debug" / "elyvienne-core")

        master_hex = subprocess.check_output([cli, "keygen", "--kind", "master"], text=True).strip()
        core_kp = json.loads(subprocess.check_output([cli, "keygen", "--kind", "ed25519"], text=True))
        agent_kp = json.loads(subprocess.check_output([cli, "keygen", "--kind", "ed25519"], text=True))
        admin_token = "py-e2e-admin"
        port = free_port()
        core_url = f"http://127.0.0.1:{port}"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            env = os.environ.copy()
            env.update(
                {
                    "ELYVIENNE_CORE_BIND": f"127.0.0.1:{port}",
                    "ELYVIENNE_DATABASE_URL": f"sqlite://{tmp / 'core.db'}",
                    "ELYVIENNE_ALLOW_INSECURE_HTTP": "true",
                    "ELYVIENNE_MASTER_KEY_HEX": master_hex,
                    "ELYVIENNE_CORE_SIGNING_KEY_HEX": core_kp["secret_hex"],
                    "ELYVIENNE_ADMIN_TOKEN": admin_token,
                }
            )
            core_proc = subprocess.Popen([core_bin], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(40):
                    try:
                        with urllib.request.urlopen(f"{core_url}/healthz", timeout=1) as r:
                            if r.status == 200:
                                break
                    except Exception:
                        time.sleep(0.1)

                api_req(
                    f"{core_url}/api/v1/clients",
                    "POST",
                    {
                        "client_id": "py_client",
                        "name": "Python App",
                        "mtls_cert_sha256": "e" * 64,
                        "ed25519_public_key": agent_kp["public_hex"],
                    },
                    admin_token,
                )

                src_dir = tmp / "src"
                enc_dir = tmp / "enc"
                src_dir.mkdir()
                (src_dir / "secret_math.py").write_text(
                    "def compute(a, b):\n    return a * b\n", encoding="utf-8"
                )

                subprocess.check_call(
                    [
                        cli,
                        "encrypt",
                        "--input",
                        str(src_dir),
                        "--output",
                        str(enc_dir),
                        "--client-id",
                        "py_client",
                        "--core-url",
                        core_url,
                        "--admin-token",
                        admin_token,
                    ]
                )

                with ElyvienneClient(
                    core_url=core_url,
                    client_id="py_client",
                    agent_signing_key_hex=agent_kp["secret_hex"],
                    core_public_key_hex=core_kp["public_hex"],
                    cache_ttl_secs=60,
                    enable_sse_revocation=True,
                ) as client:
                    time.sleep(0.12)
                    finder = install_import_hook(client, enc_dir)
                    try:
                        import secret_math  # type: ignore

                        self.assertEqual(secret_math.compute(6, 7), 42)
                    finally:
                        sys.meta_path.remove(finder)
                        sys.modules.pop("secret_math", None)

                    with self.assertRaises(ElyvienneError) as ctx:
                        client.decrypt_file(enc_dir / "secret_math.py.enc", expected_resource_id="/wrong.py")
                    self.assertEqual(ctx.exception.code, "RESOURCE_ID_MISMATCH")

                    # Suspend client -> SSE clears cache -> next decrypt must fail closed
                    api_req(
                        f"{core_url}/api/v1/clients/py_client/status",
                        "PATCH",
                        {"status": "SUSPENDED"},
                        admin_token,
                    )
                    time.sleep(0.15)
                    with self.assertRaises(ElyvienneError) as ctx2:
                        client.decrypt_file(enc_dir / "secret_math.py.enc", expected_resource_id="/secret_math.py")
                    self.assertEqual(ctx2.exception.code, "AUTHORIZATION_DENIED")
            finally:
                core_proc.terminate()
                core_proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
