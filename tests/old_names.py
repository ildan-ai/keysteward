"""The names the product carried before 3.0.0, held as data for the tests that
prove they no longer do anything.

This is the one test module that spells them out; the other tests import from
here, so the rename sweep allows the old names in this file and nowhere else in
the tests.
"""

OLD_PATH_VARIABLES = (
    "KEY_BROKER_SOCKET",
    "KEY_BROKER_CONFIG",
    "KEY_BROKER_STATUS",
    "KEY_BROKER_LOG",
)
OLD_REHEARSAL_VARIABLE = "KEY_BROKER_STAND_IN_VALUE"
OLD_READY_VARIABLE = "KEY_BROKER_READY_FD"
OLD_VARIABLE_PREFIX = "KEY_BROKER"

OLD_FOLDER = "key-broker"
OLD_SOCKET_LEAF = "broker.sock"
OLD_LOG_LEAF = "key-broker.log"

OLD_SCRIPTS = (
    "key-broker-get",
    "key-broker-request",
    "key-broker-start",
    "key-broker-stop",
    "key-broker-status",
)
