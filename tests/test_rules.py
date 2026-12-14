from hexforge_map.detect.rules import redact, scan_file
from hexforge_map.walker import walk


def findings_of(root):
    out = []
    for f in walk(root):
        out += scan_file(f)
    return out


def test_secret_is_redacted_everywhere(make_repo):
    key = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc9X"
    root = make_repo({"pay.js": f'const stripe = require("stripe")("{key}");\n'})
    fs = findings_of(root)
    assert any(f.rule_id == "secret-stripe-key" for f in fs)
    for f in fs:
        assert key not in f.snippet
        assert key[8:] not in f.snippet


def test_placeholders_are_ignored(make_repo):
    root = make_repo({"cfg.py": 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\npassword = "changeme"\n'})
    assert not [f for f in findings_of(root) if f.rule_id.startswith("secret-")]


def test_test_files_are_downgraded(make_repo):
    root = make_repo({"tests/test_db.py": 'cursor.execute("SELECT * FROM t WHERE id = %s" % uid)\n'})
    fs = findings_of(root)
    assert fs and all(f.severity == "info" for f in fs)


def test_suppression_comment(make_repo):
    root = make_repo({"a.py": 'os.system(cmd)  # hexforge: ignore\n'})
    assert not findings_of(root)


def test_js_exec_is_command_injection_not_eval_or_sql(make_repo):
    root = make_repo({"x.js": 'exec("convert " + req.query.file + " out.png");\n'})
    ids = {f.rule_id for f in findings_of(root)}
    assert "command-exec-js" in ids
    assert "eval-js" not in ids and "sql-string-build" not in ids


def test_python_rules(make_repo):
    root = make_repo({"app.py": 'import yaml\nyaml.load(request.data)\nsubprocess.run(cmd, shell=True)\napp.run(debug=True)\n'})
    ids = {f.rule_id for f in findings_of(root)}
    assert {"unsafe-deserialize", "command-exec-py", "debug-on"} <= ids


def test_env_file_committed(make_repo):
    root = make_repo({".env": "DATABASE_URL=postgres://app:Sup3rS3cretPw@db/app\n", ".env.example": "X=\n"})
    fs = findings_of(root)
    assert [f.file for f in fs if f.rule_id == "env-file-committed"] == [".env"]


def test_redact_short_and_long():
    assert redact("abc") == "***"
    assert redact("abcdefghijkl").startswith("abcd…")
