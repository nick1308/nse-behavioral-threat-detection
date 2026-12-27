"""Run the optional Playwright checks against an isolated loopback server."""
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep

import uvicorn


def main():
    with TemporaryDirectory(prefix="sentinel-browser-") as temp:
        os.environ.pop("THREAT_DETECTION_CONFIRMATIONS_FILE", None)
        os.environ.update(THREAT_DETECTION_DB_PATH=str(Path(temp) / "test.sqlite3"),
                          THREAT_DETECTION_CONFIRMATIONS="[]",
                          THREAT_DETECTION_FIELD_MAP="", THREAT_DETECTION_EVENT_TYPE_MAP="",
                          THREAT_DETECTION_API_KEY="browser-fixture")
        from threat_detection.api import main as service, risk_routes

        server = uvicorn.Server(uvicorn.Config(service.app, host="127.0.0.1", log_level="error"))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            url = f"http://127.0.0.1:{sock.getsockname()[1]}"
            thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
            thread.start()
            try:
                deadline = monotonic() + 30
                while not server.started:
                    if not thread.is_alive() or monotonic() > deadline:
                        raise RuntimeError("Test service did not start")
                    sleep(0.1)
                subprocess.run(["node", str(Path(__file__).with_name("dashboard.cjs")), url],
                               check=True, timeout=300)
            finally:
                server.should_exit = True
                thread.join(timeout=20)
                service._event_store.close()
                workspace = risk_routes.workspace()
                workspace.store.close()
                workspace.demo.close()


if __name__ == "__main__":
    main()
