"""Scan modules. Each exposes NAME and run(ctx) -> (findings, facts)."""

from . import components, email_dns, exposure, headers, intel, tls

ALL_MODULES = [tls, headers, components, exposure, email_dns, intel]
