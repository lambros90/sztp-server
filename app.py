"""
sZTP Bootstrap Server -- RFC 8572 Reference Implementation

A standalone Secure Zero Touch Provisioning server that implements the
RESTCONF API defined in RFC 8572. Provides mutual TLS authentication
using Cisco SUDI certificates and delivers CMS-signed onboarding
information to IOS-XR devices.

Endpoints:
    POST /restconf/operations/ietf-sztp-bootstrap-server:get-bootstrapping-data
        Main bootstrap endpoint. Validates the device SUDI certificate
        via mutual TLS, then returns the Ownership Voucher, Owner Certificate,
        and CMS-signed Conveyed Information.

    POST /restconf/operations/ietf-sztp-bootstrap-server:report-progress
        Receives provisioning progress reports from the device.

    GET /server-status
        Health check endpoint.

Usage:
    python3 app.py --port 7000
    python3 app.py --config /path/to/config.yaml --port 7000
    python3 app.py --no-client-cert   # Skip SUDI validation (testing only)
"""

from __future__ import annotations

import argparse
import logging
import ssl
import sys
from typing import Any

import OpenSSL.crypto
import werkzeug.serving
from flask import Flask, abort, jsonify, request

from sztp.config import load_config, ServerConfig
from sztp.db import Database
from sztp.model import build_bootstrap_response

logger = logging.getLogger("sztp-server")


def create_app(config: ServerConfig) -> Flask:
    """Create and configure the Flask application."""

    app = Flask(__name__)
    db = Database()

    RESTCONF_PREFIX = "/restconf/operations/ietf-sztp-bootstrap-server:"

    @app.route("/server-status")
    def server_status() -> tuple[str, int]:
        return "OK\n", 200

    @app.route(
        f"{RESTCONF_PREFIX}get-bootstrapping-data",
        methods=["POST"],
    )
    def get_bootstrapping_data() -> Any:
        """RFC 8572 bootstrap endpoint.

        The device POSTs its details (hw-model, os-name, os-version) or
        a signed-data-preferred flag. The server validates the SUDI client
        certificate, determines whether to send RI or OI, and returns the
        bootstrap response.
        """
        peer_cert = request.environ.get("peercert")
        if not peer_cert:
            logger.warning("Request without valid client certificate")
            abort(403, description="Invalid Client certificate")

        body = request.json
        if body is None:
            abort(400, description="Request body must be JSON")

        logger.info("Bootstrap request: %s", body)

        signed_data_preferred = "signed-data-preferred" in body

        hit_count = db.increment_hits()
        send_redirect = (
            config.redirect.count > 0 and hit_count <= config.redirect.count
        )
        if send_redirect:
            logger.info("Sending redirect information (hit %d/%d)",
                        hit_count, config.redirect.count)
        else:
            if config.redirect.count > 0:
                db.reset_hits()
            logger.info("Sending onboarding information")

        data = build_bootstrap_response(
            config=config,
            signed_data_preferred=signed_data_preferred,
            send_redirect=send_redirect,
        )

        resp = jsonify(data)
        resp.status_code = 200
        resp.content_type = "application/yang.data+json"
        return resp

    @app.route(
        f"{RESTCONF_PREFIX}report-progress",
        methods=["POST"],
    )
    def report_progress() -> tuple[str, int]:
        """RFC 8572 progress reporting endpoint.

        The device sends provisioning status updates here. The server
        stores them in memory for inspection.
        """
        peer_cert = request.environ.get("peercert")
        if not peer_cert:
            abort(403, description="Invalid Client certificate")

        progress = request.json
        if progress:
            logger.info("Progress report: %s", progress)
            db.save_report(progress)

        return "", 204

    return app


class MutualTlsHandler(werkzeug.serving.WSGIRequestHandler):
    """Custom WSGI handler that extracts the peer certificate from the
    TLS connection and injects it into the WSGI environ dict.

    This makes the client (device) certificate available to Flask via
    ``request.environ['peercert']``.
    """

    def make_environ(self) -> dict[str, Any]:
        environ = super().make_environ()
        try:
            peer_der = self.connection.getpeercert(True)
            environ["peercert"] = OpenSSL.crypto.load_certificate(
                OpenSSL.crypto.FILETYPE_ASN1, peer_der
            )
        except Exception:
            environ["peercert"] = None
        return environ


def build_ssl_context(config: ServerConfig, *, require_client_cert: bool = True) -> ssl.SSLContext:
    """Build an SSL context for mutual TLS.

    - Server presents its TLS certificate (signed by the PDC).
    - Client (device) must present its SUDI certificate, validated against
      the Cisco CA chain.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(config.tls.cert, config.tls.key)

    if require_client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(config.tls.client_ca)
    else:
        ctx.verify_mode = ssl.CERT_OPTIONAL
        logger.warning("Client certificate validation DISABLED (testing mode)")

    return ctx


def setup_logging() -> None:
    fmt = "%(asctime)s [%(levelname)-5s] %(name)s: %(message)s"
    logging.basicConfig(
        level=logging.DEBUG,
        format=fmt,
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler("server.log"),
        ],
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="sZTP Bootstrap Server (RFC 8572)"
    )
    parser.add_argument(
        "--host", default=None,
        help="Listen address (overrides config)",
    )
    parser.add_argument(
        "--port", type=int, default=None,
        help="Listen port (overrides config)",
    )
    parser.add_argument(
        "--config", default=None,
        help="Path to config.yaml (default: config.yaml or $SZTP_CONFIG)",
    )
    parser.add_argument(
        "--no-client-cert", action="store_true",
        help="Disable client certificate validation (testing only)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    setup_logging()

    config = load_config(args.config)

    host = args.host or config.host
    port = args.port or config.port

    logger.info("Starting sZTP server on %s:%d", host, port)

    app = create_app(config)
    ctx = build_ssl_context(config, require_client_cert=not args.no_client_cert)

    app.run(
        host=host,
        port=port,
        debug=False,
        ssl_context=ctx,
        request_handler=MutualTlsHandler,
    )


if __name__ == "__main__":
    main()
