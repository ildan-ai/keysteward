"""A failed `op` call shows its own error to the operator, as words from a closed set.

A value of a key must never reach the log, an error or an audit line, so the text
of `op` is not copied: a word is kept only when it is on a fixed list or is a name
the config holds.
"""

import pytest

from keysteward import table as ktable
from keysteward.backends import onepassword as onepw
from keysteward.errors import BrokerError
from test_broker import SENTINEL, StandInRunner, config_for, fake_op


def failing(short_dir, stderr: str, stdout: str = "", status: int = 1):
    body = (
        f"sys.stdout.write({stdout!r})\n"
        f"sys.stderr.write({stderr!r})\n"
        f"sys.exit({status})"
    )
    op = fake_op(short_dir, body)
    with pytest.raises(BrokerError) as caught:
        onepw.read_keys(config_for(short_dir, op), ktable.KeyTable(), StandInRunner(op))
    return str(caught.value)


def test_the_status_alone_is_not_all_the_log_says(short_dir):
    said = failing(
        short_dir,
        '[ERROR] 2026/01/02 03:04:05 "DELTA_API_KEY" isn\'t an item in the '
        '"Private" vault. Specify the item with its UUID, name, or domain.',
    )
    assert said == (
        "op inject failed with status 1; op said: error DELTA_API_KEY isn't an "
        "item in the Private vault specify the item with its uuid name or domain"
    )


def test_the_real_no_account_message_reads_whole(short_dir):
    said = failing(
        short_dir, "No accounts configured for use with 1Password CLI.\n", status=1
    )
    assert said.endswith("op said: no accounts configured for use with 1password cli")


def test_a_value_in_the_error_or_the_output_never_reaches_the_message(short_dir):
    said = failing(
        short_dir,
        f"error could not read secret {SENTINEL} item DELTA_API_KEY {SENTINEL}x",
        stdout=f"ALPHA_API_KEY={SENTINEL}\n",
    )
    assert SENTINEL not in said
    assert "DELTA_API_KEY" in said and "could not read secret ? item" in said


def test_a_value_that_is_also_a_listed_word_is_still_not_shown(short_dir):
    said = failing(short_dir, "error vault item", stdout="ALPHA_API_KEY=vault\n")
    assert said.endswith("op said: error ? item")


@pytest.mark.parametrize(
    "stdout, stderr, hidden",
    [
        ("ALPHA_API_KEY=vault\n", "error Vault item", "Vault"),
        ("ALPHA_API_KEY=vault\r\n", "error vault item", "vault"),
        ("ALPHA_API_KEY=not item\n", "error not item vault", "not"),
        ("ALPHA_API_KEY=error\nitem\nvault\n", "error item vault", "item"),
        ('ALPHA_API_KEY="vault"\n', "error vault item", "vault"),
        ("ALPHA_API_KEY=header\nvault==\n", "error vault item", "vault"),
        ("ALPHA_API_KEY=header\nvault=1\n", "error vault item", "vault"),
        ('ALPHA_API_KEY={"role":"vault"}\n', "error vault item", "vault"),
        ("ALPHA_API_KEY=vault,client\n", "error vault item", "vault"),
        ("ALPHA_API_KEY=https://vault/item\n", "error vault item", "vault"),
        ("ALPHA_API_KEY=https://api.vault/item\n", "error vault item", "vault"),
        ("ALPHA_API_KEY=my_vault\n", "error vault item", "vault"),
        ("ALPHA_API_KEY=a@vault\n", "error vault item", "vault"),
        ('ALPHA_API_KEY={"v":"dev-vault"}\n', "error vault item", "vault"),
        ('ALPHA_API_KEY={"v":"isn\'t"}\n', "error isn't item", "isn't"),
        ("ALPHA_API_KEY=" + "x" * 70000 + " vault\n", "error vault item", "vault"),
    ],
)
def test_a_value_is_hidden_in_any_case_and_across_words_and_lines(
    short_dir, stdout, stderr, hidden
):
    said = failing(short_dir, stderr, stdout=stdout)
    shown = said.split("op said: ")[1].split()
    assert hidden.lower() not in [word.lower() for word in shown]


def test_control_characters_and_non_ascii_never_reach_the_message(short_dir):
    said = failing(
        short_dir, "error \x1b[31mred\x1b[0m item\x00 caf\u00e9 \u202e vault\r\nnot"
    )
    assert said.isascii() and said.isprintable()
    assert "\x1b" not in said and "\r" not in said


def test_the_message_is_bounded(short_dir):
    said = failing(short_dir, "error item " * 2000)
    assert len(said.split("op said: ")[1]) <= 300
    assert said.endswith(" ...")


def test_a_silent_failure_keeps_the_old_message(short_dir):
    assert failing(short_dir, "") == "op inject failed with status 1"


def test_a_name_the_config_does_not_hold_is_not_shown(short_dir):
    said = failing(short_dir, "error item SOME_OTHER_NAME vault Work")
    assert "SOME_OTHER_NAME" not in said and "Work" not in said


def test_every_listed_word_is_plain_lowercase():
    from keysteward.backends import op_error

    assert all(word.isascii() and word == word.lower() for word in op_error.OP_WORDS)
