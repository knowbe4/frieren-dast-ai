"""
Proxy + CA trust environment for the operator's own tools.

Browsers are configured once (install ca.crt). Command-line tools are not:
curl, Python requests/httpx, Node, git and pip each read a different variable
for their CA bundle, so traffic from them either bypasses the MITM or fails TLS.
This builds the environment that routes them through Frieren *and* trusts its
CA, for every ecosystem at once.

Frieren's own processes never need it: no subprocess Frieren spawns goes
through the MITM (``dig`` has no TLS; the AI-gateway token fetch must NOT trust
the MITM CA).

SSL_CERT_FILE / REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE / GIT_SSL_CAINFO *replace*
the system trust store, so they point at a combined bundle (public roots from
certifi + the Frieren CA): hosts outside the proxy keep validating normally.
NODE_EXTRA_CA_CERTS is additive, so it points at the bare CA.
"""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Optional

_BUNDLE_NAME = "ca-bundle.pem"

# Variables that replace the trust store (→ combined bundle).
_BUNDLE_VARS = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
                "GIT_SSL_CAINFO", "PIP_CERT", "AWS_CA_BUNDLE")
# Variables that ADD to the trust store (→ bare CA).
_EXTRA_CA_VARS = ("NODE_EXTRA_CA_CERTS",)


def _default_ca_path() -> Path:
    from dast.proxy import cert_authority
    return cert_authority._CA_CERT_PATH


def build_ca_bundle(ca_cert_path: Optional[Path] = None, out_path: Optional[Path] = None) -> Path:
    """Write certifi's public roots + the Frieren CA to ``out_path`` (default:
    next to ca.crt). Rewritten only when missing or older than either input."""
    import certifi

    ca = Path(ca_cert_path or _default_ca_path())
    if not ca.exists():
        raise FileNotFoundError(f"Frieren CA not found at {ca} — start `dast-ai proxy` once to create it")
    out = Path(out_path or ca.with_name(_BUNDLE_NAME))
    roots = Path(certifi.where())
    newest_input = max(ca.stat().st_mtime, roots.stat().st_mtime)
    if not out.exists() or out.stat().st_mtime < newest_input:
        pem = roots.read_bytes().rstrip(b"\n") + b"\n\n# Frieren DAST-AI MITM CA\n" + ca.read_bytes()
        tmp = out.with_suffix(".tmp")
        tmp.write_bytes(pem)
        tmp.replace(out)
    return out


def proxy_env(proxy_host: str = "127.0.0.1", proxy_port: int = 8080,
              ca_cert_path: Optional[Path] = None,
              bundle_path: Optional[Path] = None) -> dict:
    """Environment variables that route a tool through the MITM and trust its CA."""
    ca = Path(ca_cert_path or _default_ca_path())
    bundle = build_ca_bundle(ca, bundle_path)
    proxy_url = f"http://{proxy_host}:{proxy_port}"
    env = {
        "HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url,
        "http_proxy": proxy_url, "https_proxy": proxy_url,
        # The dashboard and the proxy itself must not loop through the proxy.
        "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
    }
    env.update({var: str(bundle) for var in _BUNDLE_VARS})
    env.update({var: str(ca) for var in _EXTRA_CA_VARS})
    return env


def render(env: dict, shell: str = "sh") -> str:
    """Render ``env`` as lines the given shell can eval/source."""
    if shell == "fish":
        return "\n".join(f"set -gx {k} {shlex.quote(v)}" for k, v in env.items())
    if shell == "powershell":
        return "\n".join(f"$env:{k} = '{v.replace(chr(39), chr(39) * 2)}'" for k, v in env.items())
    return "\n".join(f"export {k}={shlex.quote(v)}" for k, v in env.items())
