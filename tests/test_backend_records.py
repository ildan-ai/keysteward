"""The backend accepts exactly one record per configured service."""

import pytest

from keysteward import errors as kerrors
from keysteward import table as ktable
from test_broker import FIVE, SENTINEL, fake_op, read_with

REASON = "different set of records"


def op_printing(short_dir, extra_lines: str):
    body = (
        "import re\n"
        "template = sys.stdin.read()\n"
        "for name in re.findall(r'^(\\w+)=', template, re.M):\n"
        f"    print(name + '={SENTINEL}-' + name)\n" + extra_lines
    )
    return fake_op(short_dir, body)


def test_a_value_with_a_line_break_cannot_overwrite_another_services_entry(short_dir):
    # The first service's value carries a second record that names the last service.
    op = fake_op(
        short_dir,
        "import re\n"
        "template = sys.stdin.read()\n"
        "names = re.findall(r'^(\\w+)=', template, re.M)\n"
        "print(names[0] + '=' + 'aaa')\n"
        "print(names[-1] + '=' + 'bbb')\n"
        "for name in names[1:]:\n"
        "    print(name + '=ccc')\n",
    )
    table = ktable.KeyTable()
    with pytest.raises(kerrors.BrokerError, match=REASON):
        read_with(short_dir, op, table)
    assert table.names() == []


def test_an_extra_unexpected_record_is_refused(short_dir):
    op = op_printing(short_dir, "print('UNEXPECTED=zzz')\n")
    with pytest.raises(kerrors.BrokerError, match=REASON):
        read_with(short_dir, op, ktable.KeyTable())


def test_a_missing_record_is_refused_with_its_own_reason(short_dir):
    op = fake_op(
        short_dir,
        "import re\n"
        "template = sys.stdin.read()\n"
        "for name in re.findall(r'^(\\w+)=', template, re.M)[1:]:\n"
        f"    print(name + '={SENTINEL}-' + name)\n",
    )
    with pytest.raises(kerrors.BrokerError, match=REASON):
        read_with(short_dir, op, ktable.KeyTable())


def test_a_value_ending_in_a_carriage_return_is_refused_not_silently_trimmed(short_dir):
    body = (
        "import re\n"
        "template = sys.stdin.read()\n"
        "names = re.findall(r'^(\\w+)=', template, re.M)\n"
        "for name in names[:-1]:\n"
        f"    print(name + '={SENTINEL}-' + name)\n"
        "sys.stdout.write(names[-1] + '=abc\\r\\n')\n"
    )
    table = ktable.KeyTable()
    with pytest.raises(kerrors.BrokerError, match="not one plain ASCII token"):
        read_with(short_dir, fake_op(short_dir, body), table)
    assert table.names() == []


def test_exactly_one_record_per_service_loads(short_dir):
    op = op_printing(short_dir, "")
    table = ktable.KeyTable()
    read_with(short_dir, op, table)
    assert table.names() == sorted(FIVE)
