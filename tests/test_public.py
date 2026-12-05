"""Public smoke tests for TLS 1.3 client certificate authentication."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from tlsclientauth import (
    STAGES,
    authenticate_client,
    build_transcript,
    canonical_identity,
    evaluate_policy,
    parse_certificate,
    parse_client_hello,
    verify_certificate_chain,
    verify_certificate_verify,
)

NOW = "2026-06-01T00:00:00Z"
SESSION = "ab" * 16
HELLO = "sni=api.example.org;alpn=h2,http/1.1;session=%s;sigalgs=ecdsa_secp256r1_sha256" % SESSION
LEAF_DER = "0a1b2c3d4e5f"
INTER_DER = "11223344556677"
ANCHORS = {"root-ca": "8899aabbccdd"}
LEAF = (
    LEAF_DER
    + "|client-a|intermediate-ca|api.example.org,alice.example.org"
    + "|digitalSignature+clientAuth|2026-01-01T00:00:00Z|2026-12-31T00:00:00Z"
)
INTER = (
    INTER_DER
    + "|intermediate-ca|root-ca||keyEncipherment"
    + "|2026-01-01T00:00:00Z|2026-12-31T00:00:00Z"
)
CHAIN = LEAF + ";" + INTER
POLICY = {
    "sni_suffixes": ("example.org",),
    "required_alpn": "h2",
    "allowed_issuers": ("intermediate-ca",),
    "san_domains": ("example.org",),
}


def transcript_of(*messages: str) -> str:
    return build_transcript(list(messages))


def sign(transcript: str, der: str = LEAF_DER, alg: str = "ecdsa_secp256r1_sha256") -> str:
    expected = hmac.new(bytes.fromhex(der), bytes.fromhex(transcript), hashlib.sha256).digest()
    return "%s|%s" % (alg, expected.hex())


def test_client_hello_and_certificate_encoding() -> None:
    hello = parse_client_hello(HELLO)
    assert hello["sni"] == "api.example.org"
    assert hello["alpn"] == ("h2", "http/1.1")
    assert hello["session"] == SESSION
    assert hello["sigalgs"] == ("ecdsa_secp256r1_sha256",)
    for broken in (
        HELLO + ";sni=other.example.org",
        HELLO.replace("alpn=h2,http/1.1", "alpn=h2,h2"),
        HELLO.replace("session=" + SESSION, "session=" + SESSION[:31]),
        HELLO.replace("session=" + SESSION, "session=" + SESSION.upper()),
        HELLO + ";realm=example",
    ):
        with pytest.raises(ValueError):
            parse_client_hello(broken)
    leaf = parse_certificate(LEAF)[0]
    assert leaf["sans"] == ("api.example.org", "alice.example.org")
    assert leaf["usage"] == ("digitalSignature", "clientAuth")
    assert canonical_identity(leaf) == "client-a|intermediate-ca|api.example.org,alice.example.org"
    for broken in (
        LEAF.replace(LEAF_DER, LEAF_DER.upper()),
        LEAF.replace(LEAF_DER, "0x" + LEAF_DER),
        LEAF.replace("digitalSignature+clientAuth", "digitalSignature+reboot"),
        LEAF.replace("|client-a|", "|Client-A|"),
        "|".join([LEAF] * 2),
        LEAF + ";" + INTER + ";" + LEAF + ";" + INTER,
    ):
        with pytest.raises(ValueError):
            parse_certificate(broken)


def test_chain_links_issuers_and_closes_its_window() -> None:
    ok = verify_certificate_chain(parse_certificate(CHAIN), ANCHORS, NOW)
    assert ok["state"] == "ok"
    assert ok["leaf"]["subject"] == "client-a"
    broken = CHAIN.replace("|client-a|intermediate-ca|", "|client-a|stray-ca|")
    assert verify_certificate_chain(parse_certificate(broken), ANCHORS, NOW)["reason"] == "chain_broken"
    stranger = CHAIN.replace("|intermediate-ca|root-ca|", "|intermediate-ca|other-root|")
    assert verify_certificate_chain(parse_certificate(stranger), ANCHORS, NOW)["reason"] == (
        "untrusted_anchor"
    )
    assert verify_certificate_chain((), ANCHORS, NOW)["reason"] == "empty_chain"
    edge = CHAIN.replace("2026-12-31T00:00:00Z", "2026-06-01T00:00:00Z")
    assert verify_certificate_chain(parse_certificate(edge), ANCHORS, NOW)["reason"] == "cert_expired"
    opened = CHAIN.replace("2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z")
    assert verify_certificate_chain(parse_certificate(opened), ANCHORS, NOW)["state"] == "ok"
    patient = CHAIN.replace("|digitalSignature+clientAuth|", "|keyEncipherment|")
    assert verify_certificate_chain(parse_certificate(patient), ANCHORS, NOW)["reason"] == "missing_usage"


def test_transcript_hash_and_signature_cover_every_byte() -> None:
    assert transcript_of(HELLO, CHAIN) == transcript_of(HELLO, CHAIN)
    assert transcript_of(HELLO, CHAIN) != transcript_of(CHAIN, HELLO)
    digest = transcript_of(HELLO, CHAIN)
    leaf = parse_certificate(LEAF)[0]
    good = verify_certificate_verify(sign(digest), digest, leaf)
    assert good["state"] == "ok"
    assert good["alg"] == "ecdsa_secp256r1_sha256"
    expected = bytes.fromhex(sign(digest).split("|")[1])
    padded = (expected + b"\x00").hex()
    for broken in (
        "ecdsa_secp256r1_sha256|" + padded,
        "ecdsa_secp256r1_sha256|" + expected[:4].hex(),
        "rsa_pkcs1_sha1|" + expected.hex(),
        "ecdsa_secp256r1_sha256|" + expected.hex().upper(),
        sign(transcript_of(CHAIN, HELLO)),
        "ecdsa_secp256r1_sha256|",
    ):
        with pytest.raises(ValueError):
            verify_certificate_verify(broken, digest, leaf)


def test_policy_binds_name_protocol_authority_and_names() -> None:
    hello = parse_client_hello(HELLO)
    leaf = parse_certificate(LEAF)[0]
    assert evaluate_policy(hello, leaf, POLICY)["alpn"] == "h2"
    near = parse_client_hello(HELLO.replace("sni=api.example.org", "sni=apiexample.org"))
    assert evaluate_policy(near, leaf, POLICY)["reason"] == "sni_not_permitted"
    second = parse_client_hello(HELLO.replace("alpn=h2,http/1.1", "alpn=http/1.1,h2"))
    assert evaluate_policy(second, leaf, POLICY)["reason"] == "alpn_mismatch"
    foreign = parse_certificate(LEAF.replace("|intermediate-ca|", "|stray-ca|"))[0]
    assert evaluate_policy(hello, foreign, POLICY)["reason"] == "issuer_not_permitted"
    elsewhere = parse_certificate(
        LEAF.replace("api.example.org,alice.example.org", "bob.other.org,cdn.other.org")
    )[0]
    assert evaluate_policy(hello, elsewhere, POLICY)["reason"] == "san_not_permitted"
    assert evaluate_policy(parse_client_hello(HELLO.replace("api.example.org", "example.org")), leaf,
                           POLICY)["state"] == "ok"


def test_authentication_walks_every_stage() -> None:
    digest = transcript_of(HELLO, CHAIN)
    accepted = authenticate_client(HELLO, CHAIN, sign(digest), ANCHORS, POLICY, NOW)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["identity"] == "client-a|intermediate-ca|api.example.org,alice.example.org"
    assert accepted["alpn"] == "h2"
    assert accepted["subject"] == "client-a"
    assert authenticate_client(HELLO, CHAIN, sign(digest), ANCHORS, POLICY, NOW) == accepted
    forged = authenticate_client(HELLO, CHAIN, sign(digest, "0a1b2c3d4e5e"), ANCHORS, POLICY, NOW)
    assert forged["stage"] == "signature"
    assert forged["stages"] == ["parse", "chain", "signature"]
    assert forged["identity"] == ""
    denied = authenticate_client(HELLO, CHAIN, sign(digest), ANCHORS,
                                 dict(POLICY, required_alpn="h3"), NOW)
    assert denied["stage"] == "policy"
    assert denied["stages"] == ["parse", "chain", "signature", "policy"]
    assert denied["subject"] == ""
    untrusted = authenticate_client(HELLO, CHAIN, sign(digest), {}, POLICY, NOW)
    assert untrusted["stage"] == "chain"
    assert untrusted["stages"] == ["parse", "chain"]
    assert untrusted["identity"] == ""