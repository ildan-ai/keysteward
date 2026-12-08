"""The address check and the header-name check of the proxy admission."""

import dataclasses

import pytest

from keysteward import proxy as px
from test_win_proxy import Rig, decode, proxy_config

ADDRESSES = [
    ("127.0.0.1", False),
    ("::1", False),
    ("::ffff:127.0.0.1", False),
    ("::7f00:1", False),
    ("::ffff:0:7f00:1", False),
    ("64:ff9b::7f00:1", False),
    ("64:ff9b::a9fe:a9fe", False),
    ("64:ff9b::a00:1", False),
    ("64:ff9b:1::7f00:1", False),
    ("2002:7f00:1::1", False),
    ("fec0::1", False),
    ("fec0:1::5db8:d822", False),
    ("100::1", False),
    ("2001:db8::1", False),
    ("0.0.0.0", False),
    ("::", False),
    ("100.64.0.1", False),
    ("192.0.0.8", False),
    ("198.18.0.1", False),
    ("fe80::1%lo0", False),
    ("169.254.169.254", False),
    ("::ffff:169.254.169.254", False),
    ("::a9fe:a9fe", False),
    ("::5db8:d822", False),
    ("::ffff:0:5db8:d822", False),
    ("fc00::1", False),
    ("ff02::1", False),
    ("224.0.0.1", False),
    ("not-an-address", False),
    ("", False),
    ("93.184.216.34", True),
    ("::ffff:93.184.216.34", True),
    ("64:ff9b::5db8:d822", True),
    ("2606:2800:220:1:248:1893:25c8:1946", True),
    ("8.8.8.8", True),
]


@pytest.mark.parametrize(("text", "expected"), ADDRESSES, ids=[t for t, _ in ADDRESSES])
def test_usable_address(text, expected):
    assert px.usable_address(text) is expected, (
        f"usable_address({text!r}) should be {expected}"
    )


def a_kind_config():
    """A config whose alpha proxy passes the header `x-kind` through."""
    base = proxy_config()
    proxies = dict(base.proxies)
    proxies["alpha"] = dataclasses.replace(proxies["alpha"], pass_headers=("x-kind",))
    return proxy_config(proxies=proxies)


def a_kind_header(name):
    return px.RequestHeader(
        "request",
        service="alpha",
        method="POST",
        path="/v1/x",
        headers=((name, "1"),),
        body_len=2,
    )


def test_a_non_ascii_header_name_is_refused_before_any_connection():
    # U+212A KELVIN SIGN lowers to "k", so a plain case-fold lets a look-alike
    # name through as `x-kind`; only ASCII names may pass.
    config = a_kind_config()
    refused = a_kind_header("x-\u212aind")
    with pytest.raises(px.Refusal) as caught:
        px.check_request(refused, config)
    assert caught.value.code == "malformed", (
        f"the non-ascii header name was not refused as malformed: {caught.value.code!r}"
    )
    assert caught.value.reason == "a header name is not allowed", (
        f"the refusal said something else: {caught.value.reason!r}"
    )
    rig = Rig(config=config)
    outcome, sink = rig.send(refused, body=b"{}")
    assert outcome.result == "malformed", (
        f"the handler did not refuse the name: {outcome.result!r}"
    )
    assert rig.upstream.connects == [], "a connection was made despite the refusal"
    head = decode(sink.data)[0] if sink.data else None
    assert head == {"ok": False, "code": "malformed"}, (
        f"the answer was not malformed: {head!r}"
    )
    assert any("result=malformed" in line for line in rig.lines), (
        "no audit line recorded the malformed refusal"
    )
    assert px.check_request(a_kind_header("x-kind"), config), (
        "the plain ascii name was refused too"
    )
