# tests/test_security_headers.py - the console must keep sending its security headers.
#
# These headers were previously unasserted anywhere, so removing one was a
# silent regression that only a manual live check would notice. This drives the
# real _send_html method and inspects what it actually emits, rather than
# grepping the source for the header name.
import os
import sys
import io

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT)

import web_console  # noqa: E402

REQUIRED_HEADERS = {
    "Content-Type",
    "Content-Length",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cache-Control",
}


class _Recorder:
    """Minimal stand-in for the socket side of BaseHTTPRequestHandler."""

    def __init__(self):
        self.status = None
        self.headers = []
        self.ended = False
        self.wfile = io.BytesIO()

    def send_response(self, status, *args):
        self.status = status

    def send_header(self, name, value):
        self.headers.append((name, value))

    def end_headers(self):
        self.ended = True


def _emit(body="<html></html>", status=200, extra_headers=None):
    rec = _Recorder()
    # Skip BaseHTTPRequestHandler.__init__, which expects a live socket.
    handler = web_console.Handler.__new__(web_console.Handler)
    handler.send_response = rec.send_response
    handler.send_header = rec.send_header
    handler.end_headers = rec.end_headers
    handler.wfile = rec.wfile
    handler._send_html(body, status=status, extra_headers=extra_headers)
    return rec


def test_all_required_headers_present():
    rec = _emit()
    sent = {name for name, _ in rec.headers}
    missing = REQUIRED_HEADERS - sent
    assert not missing, f"_send_html stopped emitting: {sorted(missing)}"


def test_headers_are_terminated_and_body_written():
    rec = _emit("<html>hi</html>")
    assert rec.ended is True, "end_headers() was not called"
    assert rec.wfile.getvalue() == b"<html>hi</html>"
    assert rec.status == 200


def test_content_length_matches_body():
    body = "<html>unicode \u2014 dash</html>"
    rec = _emit(body)
    declared = dict(rec.headers)["Content-Length"]
    assert int(declared) == len(body.encode("utf-8")), (
        "Content-Length must count bytes, not characters"
    )


def test_csp_forbids_scripts_and_framing():
    csp = dict(_emit().headers)["Content-Security-Policy"]
    assert "script-src 'none'" in csp, "console renders no JS; CSP must keep script-src 'none'"
    assert "frame-ancestors 'none'" in csp, "clickjacking protection must stay on"


def test_frame_options_denies_embedding():
    assert dict(_emit().headers)["X-Frame-Options"] == "DENY"


def test_permissions_policy_disables_sensitive_features():
    policy = dict(_emit().headers)["Permissions-Policy"]
    for feature in ("camera", "microphone", "geolocation"):
        assert f"{feature}=()" in policy, f"{feature} should be disabled"


def test_extra_headers_still_pass_through():
    rec = _emit(extra_headers=[("X-Custom", "yes")])
    assert ("X-Custom", "yes") in rec.headers


def test_error_status_is_honoured():
    rec = _emit("<p>nope</p>", status=403)
    assert rec.status == 403
