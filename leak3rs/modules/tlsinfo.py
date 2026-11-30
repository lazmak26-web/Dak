"""TLS certificate and protocol details, using only the standard library."""
import datetime as dt
import os
import socket
import ssl
import tempfile


def _decode_der(der):
    """Parse a certificate we could not verify (getpeercert() is empty then)."""
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(pem)
        return ssl._ssl._test_decode_cert(path)  # stable CPython helper since 3.x
    except Exception:
        return {}
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def _name(rdns):
    flat = {}
    for rdn in rdns or ():
        for key, value in rdn:
            flat.setdefault(key, value)
    return flat


def _date(value):
    try:
        return dt.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
    except (TypeError, ValueError):
        return None


def _handshake(host, port, timeout, context):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert(), tls.getpeercert(binary_form=True), tls.version(), tls.cipher()


def certificate(host, port=443, timeout=6.0):
    """Fetch the certificate and negotiated parameters.

    Returns a dict; "verified" says whether the chain and hostname validated, and
    "verify_error" why not.
    """
    verified, verify_error = True, ""
    try:
        cert, der, version, cipher = _handshake(host, port, timeout, ssl.create_default_context())
    except ssl.SSLCertVerificationError as exc:
        verified, verify_error = False, exc.verify_message or str(exc)
    except ssl.SSLError as exc:
        verified, verify_error = False, exc.reason or str(exc)
    except OSError as exc:
        raise RuntimeError(f"Cannot connect to {host}:{port}: {exc.strerror or exc}") from exc
    if not verified:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            _, der, version, cipher = _handshake(host, port, timeout, ctx)
        except (OSError, ssl.SSLError) as exc:
            raise RuntimeError(f"TLS handshake with {host}:{port} failed: {exc}") from exc
        cert = _decode_der(der)

    subject, issuer = _name(cert.get("subject")), _name(cert.get("issuer"))
    not_before, not_after = _date(cert.get("notBefore")), _date(cert.get("notAfter"))
    now = dt.datetime.now(dt.timezone.utc)
    return {
        "host": host,
        "port": port,
        "verified": verified,
        "verify_error": verify_error,
        "subject": subject.get("commonName", ""),
        "subject_org": subject.get("organizationName", ""),
        "issuer": issuer.get("commonName", ""),
        "issuer_org": issuer.get("organizationName", ""),
        "self_signed": bool(subject) and subject == issuer,
        "sans": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"],
        "not_before": not_before.date().isoformat() if not_before else "",
        "not_after": not_after.date().isoformat() if not_after else "",
        "days_left": (not_after - now).days if not_after else None,
        "serial": cert.get("serialNumber", ""),
        "protocol": version or "",
        "cipher": cipher[0] if cipher else "",
        "bits": cipher[2] if cipher else None,
    }


_VERSIONS = [("TLSv1.0", "TLSv1"), ("TLSv1.1", "TLSv1_1"), ("TLSv1.2", "TLSv1_2"), ("TLSv1.3", "TLSv1_3")]


def protocols(host, port=443, timeout=5.0):
    """Which TLS versions the server accepts. Versions this device's OpenSSL
    cannot offer are reported as "untested" rather than guessed."""
    results = []
    for label, attr in _VERSIONS:
        version = getattr(ssl.TLSVersion, attr, None)
        status = "untested"
        if version is not None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.minimum_version = version
                ctx.maximum_version = version
                if label in ("TLSv1.0", "TLSv1.1"):
                    ctx.set_ciphers("ALL:@SECLEVEL=0")
                _handshake(host, port, timeout, ctx)
                status = "accepted"
            except (ssl.SSLError, ValueError) as exc:
                text = str(exc).lower()
                status = "untested" if "no protocols available" in text or "unsupported" in text else "rejected"
            except OSError:
                status = "rejected"
        results.append({"version": label, "status": status})
    return results
