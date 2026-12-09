"""The release's check that an attestation bundle covers exactly the files on disk."""

import base64
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Dict, List

import pytest

REPO = Path(__file__).resolve().parent.parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


FILES: Dict[str, List[str]] = {
    "dist": [
        "one-0.2.0-py3-none-any.whl",
        "one-0.2.0.tar.gz",
        "two.whl",
        "three.whl",
    ],
    "sbom": ["sbom.json"],
    "digests": ["SHA256SUMS", "notes.txt"],
}


def make_files(base: Path) -> Dict[str, str]:
    """The three folders of the release with one file per entry; returns the SHA-256."""
    sums: Dict[str, str] = {}
    for folder, names in FILES.items():
        (base / folder).mkdir()
        for name in names:
            body = f"bytes of {name}".encode()
            (base / folder / name).write_bytes(body)
            sums[name] = hashlib.sha256(body).hexdigest()
    return sums


def statement(subjects: Dict[str, str]) -> bytes:
    """An in-toto statement naming each file with its digest."""
    return json.dumps(
        {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {"name": name, "digest": {"sha256": sha}}
                for name, sha in subjects.items()
            ],
        }
    ).encode()


def bundle_line(subjects: Dict[str, str]) -> str:
    """One attestation bundle as a JSON line whose DSSE payload holds the statement."""
    payload = base64.b64encode(statement(subjects)).decode()
    return json.dumps({"dsseEnvelope": {"payload": payload}}) + "\n"


def run_check(base: Path, bundle: Path, expect: int) -> int:
    return load("check_attestation").run(
        ["--bundle", str(bundle), "--expect", str(expect)]
        + [str(base / folder) for folder in FILES]
    )


def run_files(base: Path, subjects: Dict[str, str], expect: int) -> int:
    bundle = base / "bundles.jsonl"
    bundle.write_text(bundle_line(subjects))
    return run_check(base, bundle, expect)


def test_all_files_matching_passes(tmp_path, capsys):
    sums = make_files(tmp_path)
    assert run_files(tmp_path, sums, 7) == 0
    assert "7 file(s) match the attestation" in capsys.readouterr().out


def test_a_changed_byte_is_refused_with_both_digests(tmp_path, capsys):
    sums = make_files(tmp_path)
    (tmp_path / "dist" / "two.whl").write_bytes(b"a changed byte")
    assert run_files(tmp_path, sums, 7) == 1
    out = capsys.readouterr().out
    assert "two.whl" in out
    assert "attested" in out and "on disk" in out
    assert sums["two.whl"] in out


def test_a_file_on_disk_with_no_subject_is_refused(tmp_path, capsys):
    sums = make_files(tmp_path)
    del sums["notes.txt"]
    assert run_files(tmp_path, sums, 7) == 1
    out = capsys.readouterr().out
    assert "notes.txt" in out


def test_a_subject_with_no_file_on_disk_is_refused(tmp_path, capsys):
    sums = make_files(tmp_path)
    sums["gone.whl"] = sums["two.whl"]
    assert run_files(tmp_path, sums, 7) == 1
    out = capsys.readouterr().out
    assert "gone.whl" in out and "not on disk" in out


def test_a_count_other_than_expect_is_refused(tmp_path, capsys):
    sums = make_files(tmp_path)
    del sums["two.whl"]
    del sums["three.whl"]
    assert run_files(tmp_path, sums, 7) == 1
    out = capsys.readouterr().out
    assert "expected 7 files, found 5" in out


def test_two_bundles_on_two_lines_together_cover_the_files(tmp_path, capsys):
    sums = make_files(tmp_path)
    half_a = {n: s for n, s in list(sums.items())[:4]}
    half_b = {n: s for n, s in sums.items() if n not in half_a}
    bundle = tmp_path / "bundles.jsonl"
    bundle.write_text(bundle_line(half_a) + bundle_line(half_b))
    assert run_check(tmp_path, bundle, 7) == 0
    assert "7 file(s) match" in capsys.readouterr().out


def test_the_same_basename_in_two_folders_is_refused(tmp_path, capsys):
    make_files(tmp_path)
    body = b"bytes of two.whl"
    (tmp_path / "sbom" / "two.whl").write_bytes(body)
    subjects = {"two.whl": hashlib.sha256(body).hexdigest()}
    assert run_files(tmp_path, subjects, 7) == 1
    assert "two.whl" in capsys.readouterr().out


def test_a_subject_name_with_a_leading_folder_is_compared_by_basename(tmp_path, capsys):
    sums = make_files(tmp_path)
    foldered = {f"sub/dir/{n}": s for n, s in sums.items()}
    assert run_files(tmp_path, foldered, 7) == 0
    assert "7 file(s) match" in capsys.readouterr().out


def test_empty_folders_are_refused_with_the_count_line(tmp_path, capsys):
    for folder in FILES:
        (tmp_path / folder).mkdir()
    sums = {"one.whl": hashlib.sha256(b"bytes of one.whl").hexdigest()}
    assert run_files(tmp_path, sums, 7) == 1
    assert "expected 7 files, found 0" in capsys.readouterr().out


def test_a_name_attested_twice_with_different_digests_is_refused(tmp_path, capsys):
    sums = make_files(tmp_path)
    bundle = tmp_path / "bundles.jsonl"
    bundle.write_text(bundle_line(sums) + bundle_line({"two.whl": "f" * 64}))
    assert run_check(tmp_path, bundle, 7) == 1
    out = capsys.readouterr().out
    assert "two.whl: the attestation names it twice with different digests" in out


def test_a_name_attested_twice_with_the_same_digest_passes(tmp_path, capsys):
    sums = make_files(tmp_path)
    bundle = tmp_path / "bundles.jsonl"
    bundle.write_text(bundle_line(sums) + bundle_line({"two.whl": sums["two.whl"]}))
    assert run_check(tmp_path, bundle, 7) == 0


MALFORMED = {
    "not json": ("{oops\n", "the bundle is not a readable statement"),
    "no payload": (
        json.dumps({"dsseEnvelope": {}}) + "\n",
        "the bundle is not a readable statement",
    ),
    "payload not base64": (
        json.dumps({"dsseEnvelope": {"payload": "!!!"}}) + "\n",
        "the bundle is not a readable statement",
    ),
    "payload not json": (
        json.dumps(
            {"dsseEnvelope": {"payload": base64.b64encode(b"not json").decode()}}
        )
        + "\n",
        "the bundle is not a readable statement",
    ),
    "no subject": (
        json.dumps(
            {"dsseEnvelope": {"payload": base64.b64encode(b'{"_type": "x"}').decode()}}
        )
        + "\n",
        "the bundle is not a readable statement",
    ),
    "short sha": (
        bundle_line({"one.whl": "ab" * 10}),
        "has no sha256 hex of 64 characters",
    ),
}


@pytest.mark.parametrize("label", sorted(MALFORMED), ids=str)
def test_a_broken_bundle_is_refused_with_a_reason_and_no_traceback(
    tmp_path, capsys, label
):
    make_files(tmp_path)
    body, why = MALFORMED[label]
    bundle = tmp_path / "bundles.jsonl"
    bundle.write_text(body)
    status = run_check(tmp_path, bundle, 7)
    assert status == 1
    captured = capsys.readouterr()
    out = captured.out + captured.err
    assert "check_attestation:" in out
    assert why in out
    assert "Traceback" not in out


def test_a_missing_bundle_argument_exits_two(tmp_path, capsys):
    make_files(tmp_path)
    argv = ["--expect", "7"] + [str(tmp_path / f) for f in FILES]
    assert load("check_attestation").run(argv) == 2


def test_a_non_integer_expect_exits_two(tmp_path, capsys):
    sums = make_files(tmp_path)
    bundle = tmp_path / "bundles.jsonl"
    bundle.write_text(bundle_line(sums))
    argv = ["--bundle", str(bundle), "--expect", "seven"] + [
        str(tmp_path / f) for f in FILES
    ]
    assert load("check_attestation").run(argv) == 2


def test_no_folder_argument_exits_two(tmp_path, capsys):
    bundle = tmp_path / "bundles.jsonl"
    bundle.write_text(bundle_line({}))
    assert (
        load("check_attestation").run(["--bundle", str(bundle), "--expect", "0"]) == 2
    )
