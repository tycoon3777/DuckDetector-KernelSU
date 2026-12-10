#!/usr/bin/env python3
"""Local HTTP server for the KowSu/Ty KeyGate Web Portal."""

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description="Serve the KowSu/Ty KeyGate Web Portal.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Port (default: 8080)")
    args = parser.parse_args()

    if args.port in (45157, 45158):
        raise SystemExit("Ports 45157 and 45158 are reserved; choose another port such as 8080.")

    portal_dir = str(Path(__file__).resolve().parent)
    handler = partial(SimpleHTTPRequestHandler, directory=portal_dir)
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"KowSu/Ty KeyGate Web Portal running at http://{args.host}:{args.port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")


if __name__ == "__main__":
    main()
