"""Module registry.

Every scan capability is a `Module` subclass registered with `@register`. The engine
runs the modules named in the config, in order, for each host. Phase 2+ modules
(subdomains, web fingerprinting, dirs, TLS, CVE) and a drop-in plugin loader plug in
here without touching the engine.
"""
from scryer.modules.base import REGISTRY, Module, ScanContext, register  # noqa: F401
from scryer.modules import discovery, portscan, services, web, tls, content, cve, findings  # noqa: F401  (registers)
