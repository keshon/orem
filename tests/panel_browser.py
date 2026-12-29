"""Run the panel preview against its sample API in an isolated Chrome profile."""
import os
import shutil
import subprocess
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
CHROME = (os.getenv("CHROME_BIN") or shutil.which("google-chrome") or
          shutil.which("chromium") or "C:/Program Files/Google/Chrome/Application/chrome.exe")


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def check(url):
    with TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        result = subprocess.run([
            CHROME, "--headless", "--no-first-run", "--disable-background-networking",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
            "--user-data-dir=" + profile, "--virtual-time-budget=5000", "--dump-dom", url,
        ], capture_output=True, timeout=30, check=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        tag = result.stdout.decode(errors="replace").split("<html", 1)[-1].split(">", 1)[0]
        if 'data-pass="true"' not in tag or "data-error" in tag:
            raise RuntimeError(f"{url} failed {tag[:300]}")
        print(url, "passed")


def main():
    with TemporaryDirectory() as tmp:
        for folder in ("docs/uikit", "apps/internal/panel/web"):
            shutil.copytree(ROOT / folder, Path(tmp) / folder)
        page = Path(tmp) / "docs/uikit/orem.html"
        script = Path(__file__).with_suffix(".js").read_text(encoding="utf-8")
        page.write_text(page.read_text(encoding="utf-8").replace(
            "<head>", f"<head><script>{script}</script>", 1), encoding="utf-8")
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=tmp)) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/docs/uikit/orem.html"
                check(url + "?managed")
                check(url + "?view=setup&managed")
            finally:
                server.shutdown()


if __name__ == "__main__":
    main()
