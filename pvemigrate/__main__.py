"""Command line entry point: ``python3 -m pvemigrate``."""

from __future__ import annotations

import argparse
import sys
import threading
import webbrowser

from . import __version__
from .server import create_server


def _browser_url(host: str, port: int) -> str:
    display_host = "127.0.0.1" if host in ("0.0.0.0", "") else host
    if ":" in display_host and not display_host.startswith("["):
        display_host = f"[{display_host}]"
    return f"http://{display_host}:{port}/"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pvemigrate",
        description="Move Proxmox VE VMs and LXC containers between clusters and single nodes.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Address for the local web interface (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8765, help="Port for the local web interface (default: 8765).")
    parser.add_argument("--no-browser", action="store_true", help="Do not open the web browser automatically.")
    parser.add_argument("--version", action="version", version=f"PveMigrate {__version__}")
    args = parser.parse_args(argv)

    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")

    try:
        server = create_server(args.host, args.port)
    except OSError as exc:
        print(f"Could not start PveMigrate on {args.host}:{args.port}: {exc}", file=sys.stderr)
        print("Another program may already use this port. Try --port with a different number.", file=sys.stderr)
        return 1

    actual_port = server.server_address[1]
    url = _browser_url(args.host, actual_port)
    print("")
    print("  PveMigrate is running")
    print(f"  Open: {url}")
    print("  Press Ctrl+C to stop.")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("")
        print("  Warning: the web interface is reachable from other machines on this network.")
        print("  Only do this on a trusted network. Stop PveMigrate when you are done.")
    print("")

    if not args.no_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
