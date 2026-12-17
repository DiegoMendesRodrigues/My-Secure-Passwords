"""Run the PHP web service for tests, on SQLite and a local port."""

import hashlib
import shutil
import socket
import sqlite3
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

SERVER_ROOT = (
    Path(__file__).resolve().parent.parent
    / "src"
    / "my_secure_passwords_server"
)


def php_command() -> list[str] | None:
    """Return the PHP command with SQLite enabled, or ``None``."""
    php = shutil.which("php")
    if php is None:
        return None
    extension_dir = Path(php).parent / "ext"
    for extra in (
        [],
        [
            "-d",
            f"extension_dir={extension_dir}",
            "-d",
            "extension=pdo_sqlite",
            "-d",
            "extension=sqlite3",
        ],
    ):
        command = [php, *extra]
        probe = subprocess.run(
            [*command, "-r", "exit(extension_loaded('pdo_sqlite') ? 0 : 1);"],
            capture_output=True,
        )
        if probe.returncode == 0:
            return command
    return None


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class PhpService:
    """A running instance of the service with its own database."""

    def __init__(
        self,
        command: list[str],
        folder: Path,
        limits: str = "",
        extra_config: str = "",
        router: bool = True,
    ) -> None:
        """Start the service in ``folder``.

        ``limits`` replaces the rate limit entries and ``extra_config`` adds
        more entries to the PHP array of the configuration; a key repeated
        in ``extra_config`` overrides the default, as in any PHP array.
        With ``router`` false the built-in server serves the files of
        ``public`` directly (so ``new.php`` is reachable) instead of
        routing every request through ``index.php``.
        """
        self.folder = folder
        self.db_path = folder / "service.db"
        connection = sqlite3.connect(self.db_path)
        connection.executescript(
            (SERVER_ROOT / "sql" / "schema.sqlite.sql").read_text("utf-8")
        )
        connection.commit()
        connection.close()
        self.config_path = folder / "config.php"
        self.config_path.write_text(
            "<?php return ['db' => ['driver' => 'sqlite', 'path' => '"
            + self.db_path.as_posix()
            + "'], 'require_https' => false, "
            + (
                limits
                or "'limits' => ['auth_failures' => [100000, 60], "
                "'ip_requests' => [100000, 60], "
                "'token_requests' => [100000, 60]]"
            )
            + (", " + extra_config if extra_config else "")
            + "];",
            encoding="utf-8",
        )
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        routing = [str(SERVER_ROOT / "public" / "index.php")] if router else []
        self._process = subprocess.Popen(
            [
                *command,
                "-S",
                f"127.0.0.1:{self.port}",
                "-t",
                str(SERVER_ROOT / "public"),
                *routing,
            ],
            env={**_environment(), "MSP_CONFIG": str(self.config_path)},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._wait()

    def _wait(self) -> None:
        for _attempt in range(100):
            try:
                with socket.create_connection(
                    ("127.0.0.1", self.port), timeout=0.2
                ):
                    return
            except OSError:
                time.sleep(0.1)
        self.stop()
        raise RuntimeError("the PHP service did not start")

    def invite(self, days: float = 7, code: str | None = None) -> str:
        """Add an invite code to the database and return it."""
        code = (
            code
            or hashlib.sha256(str(time.time_ns()).encode()).hexdigest()[:32]
        )
        now = datetime.now(UTC)
        connection = sqlite3.connect(self.db_path)
        connection.execute(
            "INSERT INTO invites (code_hash, created_at, expires_at)"
            " VALUES (?, ?, ?)",
            (
                hashlib.sha256(code.encode()).hexdigest(),
                now.strftime("%Y-%m-%d %H:%M:%S"),
                (now + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )
        connection.commit()
        connection.close()
        return code

    def stop(self) -> None:
        """Stop the server."""
        self._process.terminate()
        try:
            self._process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._process.kill()


def _environment() -> dict[str, str]:
    import os

    return dict(os.environ)
