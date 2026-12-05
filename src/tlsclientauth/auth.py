"""TLS 1.3 client certificate authentication over a recorded handshake.

The record names the server name, the protocol list, the session ticket and the
signature algorithms offered by the server.  The certificate message carries up
to three certificates, each written as an encoded blob followed by its subject,
issuer, subject alternative names, key usage and validity window.  The verify
message is an algorithm name and a signature over the transcript hash, and the
transcript hash covers every handshake message prefix by its four byte length.
A policy then binds the server name, the negotiated protocol, the issuing
authority and the subject alternative names.  The walk is parse, chain,
signature, policy and emit; a refusal stops at its own stage, keeps the stages
already walked and clears the identity it would otherwise publish.
"""

from __future__ import annotations

import calendar
import datetime
import hashlib
import hmac
import re

ERROR = "invalid client authentication"
STAGES = ("parse", "chain", "signature", "policy", "emit")
SIGALGS = (
    "ecdsa_secp256r1_sha256",
    "ecdsa_secp384r1_sha384",
    "rsa_pss_rsae_sha256",
)
USAGES = ("digitalSignature", "keyEncipherment", "clientAuth", "serverAuth")
HEX_PATTERN = re.compile(r"[0-9a-f]+")
NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")
ALPN_PATTERN = re.compile(r"[a-z0-9][a-z0-9./-]{0,31}")
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
MAX_RECORD = 8192
MAX_CERTIFICATE = 4096


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    # The contract admits only lowercase hexadecimal, with no "0x" prefix and
    # no case folding: an uppercase digit is a different (rejected) encoding.
    text = _text(value, limit)
    if not text or not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def _domain_match(name, domain):
    """True when ``name`` is exactly ``domain`` or one of its labels."""
    domain = domain.lstrip(".")
    if not domain:
        return False
    return name == domain or name.endswith("." + domain)


def _utc(value):
    text = _text(value, 40)
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        parsed = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    return calendar.timegm(parsed.timetuple())


def parse_client_hello(record):
    """Decode one recorded ClientHello into its negotiation inputs."""
    body = _text(record, MAX_RECORD)
    fields = {}
    for chunk in body.split(";"):
        if not chunk or "=" not in chunk:
            raise ValueError(ERROR)
        name, _, value = chunk.partition("=")
        if name in fields or name not in ("sni", "alpn", "session", "sigalgs"):
            raise ValueError(ERROR)
        fields[name] = value
    for name in ("sni", "alpn", "session"):
        if name not in fields:
            raise ValueError(ERROR)
    if not NAME_PATTERN.fullmatch(fields["sni"]):
        raise ValueError(ERROR)
    protocols = tuple(fields["alpn"].split(","))
    if not 1 <= len(protocols) <= 8 or len(set(protocols)) != len(protocols):
        raise ValueError(ERROR)
    for item in protocols:
        if not ALPN_PATTERN.fullmatch(item):
            raise ValueError(ERROR)
    session = _hex(fields["session"], 64)
    if not 32 <= len(session) <= 64:
        raise ValueError(ERROR)
    offered = ()
    if "sigalgs" in fields:
        offered = tuple(fields["sigalgs"].split(","))
        if len(set(offered)) != len(offered):
            raise ValueError(ERROR)
        if any(item not in SIGALGS for item in offered):
            raise ValueError(ERROR)
    return {
        "sni": fields["sni"],
        "alpn": protocols,
        "session": session,
        "sigalgs": offered,
    }


def parse_certificate(message):
    """Decode the certificate message into ordered certificate records."""
    body = _text(message, MAX_RECORD)
    records = []
    for chunk in body.split(";"):
        parts = chunk.split("|")
        if len(parts) != 7:
            raise ValueError(ERROR)
        der, subject, issuer, names, usage, start, end = parts
        der = _hex(der, MAX_CERTIFICATE)
        if len(der) < 8:
            raise ValueError(ERROR)
        if not NAME_PATTERN.fullmatch(subject) or not NAME_PATTERN.fullmatch(issuer):
            raise ValueError(ERROR)
        entries = tuple(item for item in names.split(",") if item)
        if any(not NAME_PATTERN.fullmatch(item) for item in entries):
            raise ValueError(ERROR)
        if len(set(entries)) != len(entries):
            raise ValueError(ERROR)
        rights = tuple(item for item in usage.split("+") if item)
        if not rights or any(item not in USAGES for item in rights):
            raise ValueError(ERROR)
        records.append(
            {
                "der": der,
                "subject": subject,
                "issuer": issuer,
                "sans": entries,
                "usage": rights,
                "not_before": _utc(start),
                "not_after": _utc(end),
            }
        )
    if not records or len(records) > 3:
        raise ValueError(ERROR)
    return tuple(records)


def build_transcript(messages):
    """Hash the handshake transcript with explicit message framing."""
    if not isinstance(messages, (list, tuple)) or not messages:
        raise ValueError(ERROR)
    buffer = bytearray()
    for message in messages:
        raw = _text(message, MAX_RECORD).encode("ascii")
        buffer += len(raw).to_bytes(4, "big")
        buffer += raw
    return hashlib.sha256(bytes(buffer)).hexdigest()


def verify_certificate_chain(certificates, anchors, now):
    """Walk the presented chain to a configured anchor inside a time window."""
    result = {"state": "rejected", "reason": "", "leaf": {}}
    if not isinstance(certificates, (tuple, list)) or not certificates:
        result["reason"] = "empty_chain"
        return result
    if len(certificates) > 3:
        result["reason"] = "chain_too_long"
        return result
    for item in certificates:
        if not isinstance(item, dict):
            result["reason"] = "chain_broken"
            return result
    # Head-to-tail linkage: the issuer named by one segment is the subject of
    # the next segment closer to the trust anchor.
    for left, right in zip(certificates[:-1], certificates[1:]):
        if left["issuer"] != right["subject"]:
            result["reason"] = "chain_broken"
            return result
    if not isinstance(anchors, dict) or certificates[-1]["issuer"] not in anchors:
        result["reason"] = "untrusted_anchor"
        return result
    moment = _utc(now)
    for item in certificates:
        # Validity window is left-closed, right-open: [not_before, not_after).
        if moment < item["not_before"]:
            result["reason"] = "cert_not_yet_valid"
            return result
        if moment >= item["not_after"]:
            result["reason"] = "cert_expired"
            return result
    leaf = certificates[0]
    if "digitalSignature" not in leaf["usage"]:
        result["reason"] = "missing_usage"
        return result
    result.update(state="ok", leaf=dict(leaf))
    return result


def verify_certificate_verify(record, transcript, leaf):
    """Check the algorithm allowlist and the signature over the transcript."""
    body = _text(record, 512)
    alg, _, signature = body.partition("|")
    if not alg or alg not in SIGALGS:
        raise ValueError(ERROR)
    signature = _hex(signature, 200)
    # Fixed width: the encoded signature is exactly one SHA-256 digest.
    if len(signature) != 64:
        raise ValueError(ERROR)
    if not isinstance(leaf, dict) or not isinstance(leaf.get("der"), str):
        raise ValueError(ERROR)
    try:
        provided = bytes.fromhex(signature)
        transcript_digest = bytes.fromhex(transcript)
        leaf_key = bytes.fromhex(leaf["der"])
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    expected = hmac.new(leaf_key, transcript_digest, hashlib.sha256).digest()
    # Full, fixed-width, constant-time byte comparison of the whole signature.
    if len(provided) != len(expected) or not hmac.compare_digest(provided, expected):
        raise ValueError(ERROR)
    return {"state": "ok", "reason": "", "alg": alg, "signature": signature}


def canonical_identity(leaf):
    """Render the audited client identity in its declared order."""
    names = ",".join(leaf["sans"]) if leaf["sans"] else "-"
    return "%s|%s|%s" % (leaf["subject"], leaf["issuer"], names)


def evaluate_policy(hello, leaf, policy):
    """Bind server name, protocol, authority and names to the policy."""
    result = {"state": "rejected", "reason": "", "alpn": ""}
    suffixes = tuple(policy.get("sni_suffixes") or ())
    if not any(_domain_match(hello["sni"], item) for item in suffixes):
        result["reason"] = "sni_not_permitted"
        return result
    required = policy.get("required_alpn")
    # Negotiation hits only when the required protocol is the first offer.
    if not hello["alpn"] or hello["alpn"][0] != required:
        result["reason"] = "alpn_mismatch"
        return result
    authorities = tuple(policy.get("allowed_issuers") or ())
    if leaf["issuer"] not in authorities:
        result["reason"] = "issuer_not_permitted"
        return result
    domains = tuple(policy.get("san_domains") or ())
    if leaf["sans"]:
        allowed = any(
            _domain_match(name, item)
            for name in leaf["sans"]
            for item in domains
        )
        if not allowed:
            result["reason"] = "san_not_permitted"
            return result
    result.update(state="ok", alpn=hello["alpn"][0])
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    # The refusal lands inside ``stage``, so the audit trail records every
    # stage walked up to and including the one that stopped the walk.
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["identity"] = ""
    result["alpn"] = ""
    result["subject"] = ""
    return result


def authenticate_client(record, certificate, verify, anchors, policy, now):
    """Walk parse, chain, signature, policy and emit for one client."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "identity": "",
        "alpn": "",
        "subject": "",
    }
    try:
        hello = parse_client_hello(record)
        chain = parse_certificate(certificate)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_handshake")
    walked = verify_certificate_chain(chain, anchors, now)
    if walked["state"] != "ok":
        return _reject(result, "chain", walked["reason"])
    try:
        transcript = build_transcript([record, certificate])
        verify_certificate_verify(verify, transcript, walked["leaf"])
    except (TypeError, ValueError, KeyError):
        return _reject(result, "signature", "bad_signature")
    verdict = evaluate_policy(hello, walked["leaf"], policy)
    if verdict["state"] != "ok":
        return _reject(result, "policy", verdict["reason"])
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        identity=canonical_identity(walked["leaf"]),
        alpn=verdict["alpn"],
        subject=walked["leaf"]["subject"],
    )
    return result