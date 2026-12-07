from __future__ import annotations

import argparse
import signal
import socket
import time
from pathlib import Path

from backend.app.core.ids import is_valid_ulid, new_ulid
from backend.app.ingest.hmac_auth import is_valid_collector_secret
from backend.app.settings import Settings, get_settings

from collector.heartbeat import HeartbeatEmitter
from collector.process_poll import ProcessPoller
from collector.sender import BatchSender
from collector.watcher import start_sandbox_observer


def load_or_create_endpoint_id(data_dir: Path) -> str:
    """Persist a stable endpoint ULID across collector restarts."""
    ep_file = data_dir / ".endpoint_id"
    ep_file.parent.mkdir(parents=True, exist_ok=True)
    if ep_file.is_file():
        val = ep_file.read_text(encoding="utf-8").strip()
        if is_valid_ulid(val):
            return val
    ep_id = new_ulid()
    ep_file.write_text(ep_id, encoding="utf-8")
    return ep_id


def run_collector(
    *,
    settings: Settings,
    endpoint_id: str | None = None,
    sandbox_root: Path | None = None,
    api_url: str | None = None,
    heartbeat_interval_s: int | None = None,
) -> int:
    """Run the separate endpoint collector process until interrupted."""
    secret = (
        settings.cs_collector_secret.get_secret_value()
        if settings.cs_collector_secret is not None
        else None
    )
    if not is_valid_collector_secret(secret):
        raise RuntimeError("Valid CS_COLLECTOR_SECRET is required to run collector.")

    data_dir = settings.resolved_data_dir
    ep_id = endpoint_id or load_or_create_endpoint_id(data_dir)
    sb_root = sandbox_root or settings.cs_sandbox_root
    connect_host = (
        "127.0.0.1" if settings.cs_bind_host in ("0.0.0.0", "::") else settings.cs_bind_host
    )
    target_url = api_url or f"http://{connect_host}:{settings.cs_port}"
    hb_interval = heartbeat_interval_s or settings.heartbeat_interval_s

    sender = BatchSender(
        endpoint_id=ep_id,
        api_url=target_url,
        collector_secret=secret,  # type: ignore[arg-type]
        hostname=socket.gethostname(),
        sandbox_root=str(sb_root),
        heartbeat_interval_s=hb_interval,
        state_file=data_dir / f"collector_state_{ep_id}.json",
        spool_file=data_dir / f"collector_spool_{ep_id}.jsonl",
    )
    hb_emitter = HeartbeatEmitter()
    proc_poller = ProcessPoller(seed_existing=True)

    running = True

    def _handle_signal(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    observer = start_sandbox_observer(sb_root, sender.enqueue)
    sender.enqueue("heartbeat", hb_emitter.build_payload(spooled_count=sender.queued_count))
    sender.flush(max_retries=1)

    last_hb = time.monotonic()
    last_proc = time.monotonic()
    last_flush = time.monotonic()
    try:
        while running:
            now = time.monotonic()
            if now - last_proc >= 1.0:
                for proc_ev in proc_poller.poll():
                    sender.enqueue("process_start", proc_ev)
                last_proc = now

            if now - last_hb >= hb_interval:
                sender.enqueue(
                    "heartbeat", hb_emitter.build_payload(spooled_count=sender.queued_count)
                )
                last_hb = now

            if now - last_flush >= 0.5:
                sender.flush(max_retries=1)
                last_flush = now

            time.sleep(0.1)
    finally:
        observer.stop()
        observer.join(timeout=2.0)
        sender.persist_spool()

    return 0


def main() -> int:
    """CLI entrypoint for the separate CyberSentinel endpoint collector process."""
    parser = argparse.ArgumentParser(description="CyberSentinel endpoint telemetry collector")
    parser.add_argument("--endpoint-id", type=str, default=None)
    parser.add_argument("--sandbox-root", type=Path, default=None)
    parser.add_argument("--api-url", type=str, default=None)
    parser.add_argument("--heartbeat-interval", type=int, default=None)
    args = parser.parse_args()

    cfg = get_settings()
    return run_collector(
        settings=cfg,
        endpoint_id=args.endpoint_id,
        sandbox_root=args.sandbox_root,
        api_url=args.api_url,
        heartbeat_interval_s=args.heartbeat_interval,
    )


if __name__ == "__main__":
    raise SystemExit(main())
