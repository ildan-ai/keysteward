"""The signer pin for the Windows backend program, and the check on its evidence.

A subject names a publisher, but any certificate authority the system trusts can
issue a certificate with the same subject, so the subject alone is not an
identity. The vendor (AgileBits, the 1Password maker) signs through Microsoft
ID Verified code signing, which issues a new leaf key on every certificate
(every three days), so a pin on the leaf public key would break at every
release. Instead the pin is the PAIR of an identity-validation extended key
usage OID (under ``1.3.6.1.4.1.311.97.``, issued by Microsoft per validated
identity) and the SHA-256 of the root certificate's SubjectPublicKeyInfo (the
Microsoft Identity Verification Root Certificate Authority 2020). An identity
OID means something only under Microsoft's root, so the two are checked
together. The pin is recorded only when two sources agree: the installed
program and the vendor's own installer. The evidence file in this repository
(hashes and where each was read, never a binary) is checked at release, and a
pin with fewer than two agreeing sources is refused.
"""

from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, List, Set, Tuple

# The subject the vendor publishes for its signing certificate.
OP_SIGNER_SUBJECT = "CN=Agilebits, O=Agilebits, L=Toronto, S=Ontario, C=CA"
# Identity pins: each is (identity EKU OID, root key SHA-256 hex), recorded only
# when two sources agree (docs/op-signer-pin-evidence.json). An empty set makes
# the backend refuse (fail closed).
OP_IDENTITY_PINS: FrozenSet[Tuple[str, str]] = frozenset(
    {
        (
            "1.3.6.1.4.1.311.97.661420558.769123285.207353056.500447802",
            "dedb13bcde2375995a1c37bd68a7c4a82af5cbb9c4df821b62d5733009028f07",
        )
    }
)

SHA256_HEX = re.compile(r"[0-9a-f]{64}")
IDENTITY_OID = re.compile(r"1\.3\.6\.1\.4\.1\.311\.97\.\d+(\.\d+)+")
REQUIRED_KINDS = ("installed-binary", "vendor-installer")
REQUIRED_SOURCES = len(REQUIRED_KINDS)


def check_evidence(
    evidence: Dict[str, Any],
    pins: FrozenSet[Tuple[str, str]] = OP_IDENTITY_PINS,
) -> List[str]:
    """Why the evidence does not support the pins; an empty list means it does."""
    problems: List[str] = []
    entries = evidence.get("pins", [])
    # Build a lookup from (identity_eku, root_key_sha256) -> entry.
    by_pair: Dict[Tuple[str, str], Dict[str, Any]] = {}
    if isinstance(entries, list):
        for entry in entries:
            if (
                isinstance(entry, dict)
                and isinstance(entry.get("identity_eku"), str)
                and isinstance(entry.get("root_key_sha256"), str)
            ):
                by_pair[(entry["identity_eku"], entry["root_key_sha256"])] = entry
    for oid, root_key in sorted(pins):
        if not IDENTITY_OID.fullmatch(oid):
            problems.append(f"pin OID {oid[:40]} is not a Microsoft identity OID")
            continue
        if oid == "1.3.6.1.4.1.311.97.1.0":
            problems.append(f"pin OID {oid} is the generic marker, not an identity")
            continue
        if not SHA256_HEX.fullmatch(root_key):
            problems.append(f"pin root key {root_key[:12]} is not a lowercase SHA-256")
            continue
        entry = by_pair.get((oid, root_key))
        if entry is None:
            problems.append(f"pin ({oid[:20]}, {root_key[:12]}) has no evidence")
            continue
        if entry.get("subject") != OP_SIGNER_SUBJECT:
            problems.append(
                f"pin ({oid[:20]}, {root_key[:12]}) evidence names another signer subject"
            )
        sources = entry.get("sources")
        if not isinstance(sources, list):
            problems.append(
                f"pin ({oid[:20]}, {root_key[:12]}) evidence has no sources"
            )
            continue
        kinds: Set[str] = set()
        for source in sources:
            if (
                isinstance(source, dict)
                and source.get("identity_eku") == oid
                and source.get("root_key_sha256") == root_key
            ):
                kind = source.get("kind")
                if isinstance(kind, str):
                    kinds.add(kind)
        unknown_kind_sources = [
            source
            for source in sources
            if isinstance(source, dict)
            and source.get("identity_eku") == oid
            and source.get("root_key_sha256") == root_key
            and not isinstance(source.get("kind"), str)
        ]
        for _ in unknown_kind_sources:
            problems.append(
                f"pin ({oid[:20]}, {root_key[:12]}) has a source of an unknown kind "
                "(not a string)"
            )
        disagree = [
            source
            for source in sources
            if not isinstance(source, dict)
            or source.get("identity_eku") != oid
            or source.get("root_key_sha256") != root_key
        ]
        if disagree:
            problems.append(
                f"pin ({oid[:20]}, {root_key[:12]}) has a source that gives another identity"
            )
        unknown = sorted(kinds - set(REQUIRED_KINDS))
        for kind in unknown:
            problems.append(
                f"pin ({oid[:20]}, {root_key[:12]}) has a source of an unknown kind "
                f"{str(kind)[:40]!r}"
            )
        agreeing = [kind for kind in REQUIRED_KINDS if kind in kinds]
        if len(agreeing) < REQUIRED_SOURCES:
            missing = [kind for kind in REQUIRED_KINDS if kind not in kinds]
            problems.append(
                f"pin ({oid[:20]}, {root_key[:12]}) has {len(agreeing)} agreeing "
                f"source kind(s); {REQUIRED_SOURCES} are required; missing: "
                + ", ".join(missing)
            )
    return problems
