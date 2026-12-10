"""The threat model states the hand-out ceiling the code enforces and carries the 2.0 residuals.

A number in a page that the code changed, or a residual the release record asks the
page to carry, fails here by name. The ceiling is read from the code, so a later change
to it fails this test until the page follows.
"""

import re
from pathlib import Path

import pytest

from keysteward import ratelimit

REPO = Path(__file__).resolve().parent.parent
MODEL = (REPO / "docs" / "threat-model.md").read_text()


def test_the_threat_model_names_the_hand_out_ceiling_the_code_enforces():
    claims = re.findall(
        r"hand_out_max_per_hour`, default (\d+), ceiling ([\d,]+)\)", MODEL
    )
    assert claims, "the threat model no longer states the hand-out default and ceiling"
    for default, ceiling in claims:
        assert int(default) == ratelimit.HAND_OUT_PER_HOUR
        assert int(ceiling.replace(",", "")) == ratelimit.HAND_OUT_CEILING, (
            f"docs/threat-model.md says ceiling {ceiling}; the code enforces "
            f"{ratelimit.HAND_OUT_CEILING}"
        )


@pytest.mark.parametrize(
    "label", ["R262.Am13.1", "R262.Am13.2", "R262.Am13.3", "R262.Am13.4"]
)
def test_the_threat_model_carries_each_residual_the_2_0_record_asks_for(label):
    assert f"**{label}," in MODEL, f"docs/threat-model.md has no residual {label}"
