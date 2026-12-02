import http.client
import os
import subprocess
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "artifacts" / "video"
OUT_DIR.mkdir(parents=True, exist_ok=True)
PORT = int(os.environ.get("DEMO_PORT", "4172"))
BASE_URL = f"http://127.0.0.1:{PORT}"


def wait_for_server(timeout_s: float = 15.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=2)
            conn.request("GET", "/api/state")
            resp = conn.getresponse()
            conn.close()
            if resp.status == 200:
                return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("Demo server did not become ready in time")


def main() -> None:
    env = {**os.environ, "PORT": str(PORT)}
    proc = subprocess.Popen(
        ["node", "--import", "tsx", "src/server.ts"],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    console_errors = []
    try:
        wait_for_server()
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-proxy-server"])
            context = browser.new_context(
                viewport={"width": 1920, "height": 1080},
                record_video_dir=str(OUT_DIR),
                record_video_size={"width": 1920, "height": 1080},
            )
            page = context.new_page()
            page.on("pageerror", lambda err: console_errors.append(str(err)))
            page.goto(BASE_URL, wait_until="networkidle")
            page.wait_for_timeout(12000)
            page.screenshot(path=str(OUT_DIR / "01_isolated_mask.png"))

            scenarios = [
                ("safe_bounded_transfer", 13000),
                ("attack_set_authority", 8000),
                ("attack_fee_payer_main", 8000),
                ("attack_token2022_perm_delegate", 8000),
                ("attack_v0_alt_unresolved", 8000),
                ("attack_replay_tx", 10000),
            ]
            for idx, (scenario, wait_ms) in enumerate(scenarios, start=2):
                page.click(f'button[data-scenario="{scenario}"]')
                page.wait_for_timeout(wait_ms)
                page.screenshot(path=str(OUT_DIR / f"0{idx}_{scenario}.png"))

            page.click("#revokeBtn")
            page.wait_for_timeout(4000)
            page.click('button[data-scenario="safe_bounded_transfer"]')
            page.wait_for_timeout(11000)
            page.screenshot(path=str(OUT_DIR / "08_revoked_blocked.png"))

            video = page.video
            context.close()
            browser.close()
            if video:
                target = OUT_DIR / "vkx-secure-authorization-demo.webm"
                if target.exists():
                    target.unlink()
                Path(video.path()).rename(target)
                print(f"Saved video: {target}")
        if console_errors:
            raise RuntimeError(f"Page errors detected: {console_errors}")
        print("Playwright recording completed cleanly.")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    main()
