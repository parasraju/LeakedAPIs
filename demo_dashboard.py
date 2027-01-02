"""Synthetic, read-only preview of the dashboard.

Run with ``python demo_dashboard.py``. This file is deliberately separate from
the real application: it imports nothing from ``api``, opens no database or JSON
file, reads no credentials and makes no outbound request. Every record below is
made up.
"""

import argparse

from flask import Flask, abort, render_template_string, request

REDACTED = "[REDACTED]"
BANNER = "Synthetic demo / read-only"

FIXTURE_KEYS = (
    {
        "service": "DemoService A",
        "status": "valid",
        "repo": "demo-owner/demo-webapp",
        "found": "2000-01-01 09:00 UTC",
        "key": REDACTED,
    },
    {
        "service": "DemoService B",
        "status": "invalid",
        "repo": "demo-owner/demo-scripts",
        "found": "2000-01-02 10:30 UTC",
        "key": REDACTED,
    },
    {
        "service": "DemoService A",
        "status": "invalid",
        "repo": "demo-owner/demo-notes",
        "found": "2000-01-03 14:15 UTC",
        "key": REDACTED,
    },
)

STATES = {
    "populated": ("Example results. Nothing here was scanned.", FIXTURE_KEYS),
    "empty": ("No records yet.", ()),
    "stale": (
        "Data may be out of date: the last refresh (simulated) failed. "
        "Showing the previous example results.",
        FIXTURE_KEYS,
    ),
    "error": ("Records could not be loaded (simulated error).", ()),
}

PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ banner }}</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 0; color: #1c1917; background: #fafaf9; }
    .banner { position: sticky; top: 0; padding: 12px; text-align: center; font-weight: 700;
              background: #fde68a; border-bottom: 2px solid #b45309; }
    main { max-width: 900px; margin: 0 auto; padding: 16px; }
    nav a { margin-right: 12px; }
    nav a[aria-current] { font-weight: 700; }
    .notice { border: 1px solid #d6d3d1; border-radius: 8px; padding: 12px; background: #fff; }
    .scroll { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; background: #fff; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid #e7e5e4; }
  </style>
</head>
<body>
  <div class="banner" role="note">{{ banner }}</div>
  <main>
    <h1>API Instructor dashboard preview</h1>
    <nav aria-label="Demo states">
      {% for name in states %}
      <a href="?state={{ name }}"{% if name == state %} aria-current="page"{% endif %}>{{ name }}</a>
      {% endfor %}
    </nav>
    <p class="notice" role="{{ 'alert' if state == 'error' else 'status' }}">{{ message }}</p>
    <p>Total: {{ rows|length }} |
       Valid: {{ rows|selectattr('status', 'equalto', 'valid')|list|length }} |
       Invalid: {{ rows|selectattr('status', 'equalto', 'invalid')|list|length }}</p>
    {% if rows %}
    <div class="scroll">
      <table>
        <thead><tr><th>Key</th><th>Service</th><th>Status</th><th>Repository</th><th>Found</th></tr></thead>
        <tbody>
          {% for row in rows %}
          <tr><td>{{ row.key }}</td><td>{{ row.service }}</td><td>{{ row.status }}</td><td>{{ row.repo }}</td><td>{{ row.found }}</td></tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
    {% endif %}
  </main>
</body>
</html>
"""

app = Flask(__name__, static_folder=None, template_folder=None)


@app.get("/")
def index():
    state = request.args.get("state", "populated")
    if state not in STATES:
        abort(404)
    message, rows = STATES[state]
    return render_template_string(
        PAGE, banner=BANNER, states=STATES, state=state, message=message, rows=rows
    )


@app.after_request
def lock_down(response):
    # The browser may not load or send anything beyond this page and its inline style.
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; "
        "frame-ancestors 'none'; base-uri 'none'"
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def _valid_port(value):
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Port must be an integer between 1 and 65535.") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("Port must be an integer between 1 and 65535.")
    return port


def main(argv=None):
    parser = argparse.ArgumentParser(description=BANNER)
    parser.add_argument(
        "--port", type=_valid_port, default=5001, help="local port (1-65535, default: 5001)"
    )
    args = parser.parse_args(argv)
    # load_dotenv=False stops Flask from reading .env or .flaskenv files.
    app.run(host="127.0.0.1", port=args.port, debug=False, use_reloader=False, load_dotenv=False)


if __name__ == "__main__":
    main()
