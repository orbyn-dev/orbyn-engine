"""Check mail wiring without a Docker daemon, real env files or SMTP traffic."""

import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
GMAIL_URL = "smtp://relay%40example.com:fake%3Ap%40ss%2F@smtp.gmail.com:587?tls=required"
RELAY_URL = "smtp://relay%40example.com:fake%3Ap%40ss%2F@smtp-relay.gmail.com:587?tls=required"


def render(files, *, env_file=os.devnull, **settings):
    command = ["docker", "compose", "--env-file", env_file]
    for name in files:
        command.extend(["-f", name])
    result = subprocess.run(
        [*command, "config", "--format", "json"],
        cwd=ROOT,
        env={k: os.environ[k] for k in ("PATH", "HOME")} | settings,
        capture_output=True,
        check=True,
    )
    return json.loads(result.stdout)["services"]


class MailCompose(unittest.TestCase):
    def test_authenticated_gmail_from_example_files(self):
        for template, files in [
            (".env.example", ["compose.yaml"]),
            (".env.local.example", ["compose.yaml", "compose.local.yaml"]),
            (".env.staging.example", ["compose.staging.yaml"]),
        ]:
            with self.subTest(template=template), tempfile.TemporaryDirectory() as directory:
                lines = (ROOT / template).read_text().splitlines()
                for setting in ("ORBYN_MAIL", "ORBYN_SMTP_URL", "ORBYN_MAIL_FROM"):
                    matches = [i for i, line in enumerate(lines) if line.startswith(f"# {setting}=")]
                    self.assertEqual(len(matches), 1, setting)
                    index = matches[0]
                    lines[index] = lines[index].removeprefix("# ")
                settings = "\n".join(lines).replace("REPLACE_WITH_ENCODED_APP_PASSWORD", "fake%3Ap%40ss%2F")
                env_file = Path(directory) / ".env"
                env_file.write_text(settings + "\n")
                services = render(files, env_file=env_file, ORBYN_AUTH_SETUP="placeholder")
                worker = services["worker"]["environment"]
                self.assertEqual(worker["ORBYN_MAIL"], "")
                self.assertEqual(worker["ORBYN_SMTP_URL"], GMAIL_URL)
                self.assertEqual(worker["ORBYN_MAIL_FROM"], "Orbyn <reminders@example.com>")
                for name, service in services.items():
                    if name != "worker":
                        self.assertNotIn("ORBYN_SMTP_URL", service.get("environment", {}))
                        self.assertNotIn("fake%3Ap%40ss%2F", json.dumps(service))

    def test_production_preflight(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = root / "scripts"
            scripts.mkdir()
            deploy = scripts / "deploy-staging.sh"
            deploy.write_bytes((ROOT / "scripts" / deploy.name).read_bytes())
            shutil.copy(ROOT / "scripts/check_mail_config.py", scripts)
            shutil.copy(ROOT / "compose.staging.yaml", root)
            # Stub daemon availability only. Resolve the actual Compose model.
            docker = root / "docker"
            docker.write_text(
                '#!/bin/sh\nif [ "$1" = info ]; then exit 0; fi\nexec "$REAL_DOCKER" "$@"\n'
            )
            docker.chmod(0o700)
            required = "POSTGRES_PASSWORD=test\nORBYN_AUTH_SETUP=test\n"
            relay = f"ORBYN_SMTP_URL={RELAY_URL}\nORBYN_MAIL_FROM=hello@example.com\n"
            for settings, overrides, success in [
                (relay, {}, False),
                ("ORBYN_MAIL=log\n" + relay, {}, False),
                ("ORBYN_MAIL=\n", {}, False),
                ("ORBYN_MAIL=\n" + relay, {}, True),
                ("ORBYN_MAIL=\n" + relay, {"ORBYN_SMTP_URL": ""}, False),
                ("ORBYN_MAIL=\n" + relay, {"ORBYN_MAIL": "log"}, False),
                ("ORBYN_MAIL=log\n", {"ORBYN_ENV": "staging"}, True),
                ("ORBYN_ENV=staging\nORBYN_MAIL=log\n", {"ORBYN_ENV": "production"}, False),
                ("ORBYN_MAIL=log\n", {}, False),
            ]:
                (root / ".env.staging").write_text(required + "ORBYN_ENV=production # live\n" + settings)
                result = subprocess.run(
                    ["bash", str(deploy), "--check"],
                    env={
                        "PATH": os.pathsep.join([directory, str(Path(sys.executable).parent), os.environ["PATH"]]),
                        "HOME": os.environ["HOME"],
                        "REAL_DOCKER": shutil.which("docker"),
                        **overrides,
                    },
                    capture_output=True,
                )
                self.assertEqual(result.returncode == 0, success)
                self.assertNotIn(b"fake", result.stdout + result.stderr)

    def test_bad_render_never_prints_input(self):
        result = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts/check_mail_config.py")],
            input=b'{"fake-password": invalid}',
            capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"fake", result.stdout + result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_relay_and_defaults(self):
        for files in [
            ["compose.yaml", "compose.local.yaml"],
            ["compose.staging.yaml"],
        ]:
            with self.subTest(files=files):
                defaults = render(files)
                for service in ("worker", "server"):
                    self.assertEqual(defaults[service]["environment"]["ORBYN_MAIL"], "log-codes")
                self.assertFalse(defaults["worker"]["environment"]["ORBYN_SMTP_URL"])
                services = render(
                    files,
                    ORBYN_MAIL="",
                    ORBYN_SMTP_URL=RELAY_URL,
                    ORBYN_MAIL_FROM="Orbyn <hello@example.com>",
                    ORBYN_AUTH_SETUP="placeholder",
                )
                for service in ("worker", "server"):
                    self.assertEqual(services[service]["environment"]["ORBYN_MAIL"], "")
                worker = services["worker"]["environment"]
                self.assertEqual(worker["ORBYN_SMTP_URL"], RELAY_URL)
                self.assertEqual(worker["ORBYN_MAIL_FROM"], "Orbyn <hello@example.com>")
                self.assertEqual(worker["ORBYN_AUTH_SETUP"], "placeholder")
                for name, service in services.items():
                    if name != "worker":
                        self.assertNotIn("ORBYN_SMTP_URL", service.get("environment", {}))


if __name__ == "__main__":
    unittest.main()
