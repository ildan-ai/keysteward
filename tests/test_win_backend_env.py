"""The environment `op.exe` is started with."""

from keysteward.runners import windows as rw
from test_win_runner import rig

HOSTILE = {
    "OP_SERVICE_ACCOUNT_TOKEN": "not-a-real-token",
    "OP_SESSION_example": "not-a-real-session",
    "OP_CONNECT_HOST": "http://127.0.0.1:1",
    "OP_CONFIG_DIR": r"C:\nowhere\config",
    "HTTPS_PROXY": "http://127.0.0.1:1",
    "SSL_CERT_FILE": r"C:\nowhere\ca.pem",
    "PATH": r"C:\Users\someone\evil",
}


def test_windows_op_gets_the_named_variables_and_the_system_folder_as_path():
    given = {
        **HOSTILE,
        "SystemRoot": r"C:\Windows",
        "LocalAppData": r"C:\Users\svc\AppData\Local",
        "temp": r"C:\Temp",
    }
    assert rw.windows_backend_environment(given) == {
        "SystemRoot": r"C:\Windows",
        "LocalAppData": r"C:\Users\svc\AppData\Local",
        "temp": r"C:\Temp",
        "PATH": r"C:\Windows\System32",
    }


def test_windows_op_keeps_the_account_choice_and_the_unlock_setting():
    given = {
        **HOSTILE,
        "SystemRoot": r"C:\Windows",
        "OP_ACCOUNT": "acct",
        "op_biometric_unlock_enabled": "true",
    }
    env = rw.windows_backend_environment(given)
    assert env["OP_ACCOUNT"] == "acct"
    assert env["op_biometric_unlock_enabled"] == "true"
    assert not {name for name in HOSTILE if name.startswith("OP_")} & set(env)


def test_the_spawned_op_is_given_that_environment_and_no_other(monkeypatch):
    for name, value in HOSTILE.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    _, runner, spawn = rig()
    runner.run(["inject"], b"template", 5)
    _, options = spawn.calls[0]
    env = options["env"]
    assert not {"OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_HOST", "HTTPS_PROXY"} & set(env)
    assert env["PATH"] == r"C:\Windows\System32"
