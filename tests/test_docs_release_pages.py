"""The public pages say what the repository shows: the document list, the attestation claim, the record."""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
README = (REPO / "README.md").read_text()
MODEL = (REPO / "docs" / "threat-model.md").read_text()
RECORD = (REPO / "governance" / "defensive-publication-record.md").read_text()
RELEASE = (REPO / ".github" / "workflows" / "release.yml").read_text()


def test_the_readme_lists_every_page_of_docs_that_it_can_link():
    listed = README.split("## Documents", 1)[1].split("\n## ", 1)[0]
    for page in ("contract.md", "adapters.md", "quickstart.md", "threat-model.md"):
        assert f"(docs/{page})" in listed, f"the Documents list has no link to {page}"


def test_the_threat_model_claims_publish_attestations_no_further_than_the_workflow_asks():
    assert "attestations: true" in RELEASE
    assert "of 0.1.0" not in MODEL, (
        "a release number is pinned in the attestation claim"
    )
    assert "does not claim it for any release" in MODEL


def test_the_publication_record_has_a_row_for_each_version_with_a_tag_and_a_pypi_cell():
    rows = {
        cells[0]: cells
        for cells in (
            [c.strip() for c in line.strip("|").split("|")]
            for line in RECORD.splitlines()
            if line.startswith("| ") and not line.startswith("| ---")
        )
    }
    for version in ("0.1.0", "0.2.0", "2.0.0", "3.0.0", "3.1.0", "3.1.1", "3.2.0"):
        assert version in rows, f"no row for {version}"
    for version in ("0.1.0", "0.2.0"):
        assert re.search(rf"`v{re.escape(version)}`", rows[version][1])
        assert "ildan-keysteward" in rows[version][2]
    assert "yanked" in rows["0.1.0"][2]
    assert "yanked" not in rows["0.2.0"][2]
