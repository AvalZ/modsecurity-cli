"""End-to-end tests: they run the CLI against the real libmodsecurity bindings."""
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

RULES = r"""
SecRule ARGS "@contains evil" "id:1001,phase:2,pass,log,msg:'evil argument',severity:'CRITICAL'"
SecRule ARGS "@contains wicked" "id:1002,phase:2,pass,log,msg:'wicked argument',severity:'CRITICAL'"
SecRule ARGS_NAMES "@streq second" "id:1003,phase:2,pass,log,msg:'second key',severity:'CRITICAL'"
SecRule &ARGS:dup "@eq 2" "id:1004,phase:2,pass,log,msg:'duplicate key',severity:'CRITICAL'"
SecRule REQUEST_HEADERS:Referer "@streq http://example.com:8080/a?b=c" "id:1005,phase:1,pass,log,msg:'full referer',severity:'CRITICAL'"
SecRule ARGS "@rx ^(a+)+$" "id:1006,phase:2,pass,log,msg:'slow regex',severity:'CRITICAL'"
SecRule TX:MSC_PCRE_LIMITS_EXCEEDED "@eq 1" "id:1007,phase:2,pass,log,msg:'PCRE limits exceeded',severity:'CRITICAL'"
SecRule REQUEST_FILENAME "@streq /test" "id:1008,phase:1,pass,log,msg:'path only',severity:'INFO'"
SecRule REQUEST_FILENAME "@streq /" "id:1009,phase:1,pass,log,msg:'root path',severity:'INFO'"
SecRule REQUEST_FILENAME "@contains ://" "id:1010,phase:1,pass,log,msg:'URL in path',severity:'INFO'"
"""


@pytest.fixture
def rules_dir(tmp_path):
    path = tmp_path / "rules"
    path.mkdir()
    (path / "test.conf").write_text(RULES)
    return path


@pytest.fixture
def run(rules_dir):
    def _run(*args, rules=rules_dir):
        return subprocess.run(
            [sys.executable, "main.py", "--rules", str(rules), *args],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )
    return _run


# Bug 1: configuration files that fail to load

def test_default_config_enforces_pcre_limits(run):
    # 2^16 backtracking steps exceed SecPcreMatchLimit (1000) but not the PCRE
    # default (10 million), so rule 1007 only matches if the config is active.
    result = run("-v", "a" * 16 + "b")
    assert result.returncode == 0, result.stderr
    assert "1007" in result.stdout


def test_default_config_loads_without_errors(run):
    result = run("harmless")
    assert result.returncode == 0
    assert result.stdout.strip() == "0"
    assert result.stderr == ""


@pytest.mark.parametrize("content", [None, "SecNotADirective On\n"], ids=["missing", "invalid"])
def test_config_load_error_is_reported(run, tmp_path, content):
    config = tmp_path / "broken.conf"
    if content is not None:
        config.write_text(content)
    result = run("--config", str(config), "evil")
    assert result.returncode == 1
    assert result.stdout == ""  # no score computed from a partial configuration
    assert f"Error: could not load {config}" in result.stderr


def test_rules_load_error_is_reported(run, rules_dir):
    broken = rules_dir / "broken.conf"
    broken.write_text("SecNotADirective On\n")
    result = run("evil")
    assert result.returncode == 1
    assert f"Error: could not load {broken}" in result.stderr


def test_every_load_error_is_reported_with_its_own_message(run, tmp_path):
    first, second = tmp_path / "first.conf", tmp_path / "second.conf"
    result = run("--config", str(first), "--config", str(second), "evil")
    assert result.returncode == 1
    # libmodsecurity accumulates messages: the first must not be repeated
    assert result.stderr.count(f"Failed to open the file: {first}") == 1
    assert result.stderr.count(f"Failed to open the file: {second}") == 1


def test_empty_rules_directory_is_reported(run, tmp_path):
    result = run("evil", rules=tmp_path / "nowhere")
    assert "Warning: no rule files (*.conf) found" in result.stderr


# Bug 2: several payloads

def test_all_payloads_are_evaluated_without_keys(run):
    result = run("-v", "harmless", "evil", "wicked")
    assert result.returncode == 0, result.stderr
    assert "1001" in result.stdout
    assert "1002" in result.stdout


def test_single_payload_keeps_default_key(run):
    assert "?q=evil\n" in run("-v", "evil").stdout


def test_explicit_keys_are_matched_with_payloads(run):
    result = run("-v", "-k", "first", "-k", "second", "harmless", "evil")
    assert "?first=harmless&second=evil\n" in result.stdout
    assert "1003" in result.stdout


def test_repeated_keys_are_all_sent(run):
    assert "1004" in run("-v", "-k", "dup", "-k", "dup", "x", "y").stdout


def test_key_count_mismatch_is_rejected(run):
    result = run("-k", "first", "harmless", "evil")
    assert result.returncode == 2
    assert "1 key" in result.stderr


# Bug 3: headers

def test_header_value_may_contain_colons(run):
    result = run("-v", "-H", "Referer: http://example.com:8080/a?b=c", "harmless")
    assert result.returncode == 0, result.stderr
    assert "1005" in result.stdout


def test_header_without_colon_is_rejected(run):
    result = run("-H", "Referer", "harmless")
    assert result.returncode == 2
    assert "Traceback" not in result.stderr
    assert "Referer" in result.stderr


# Request URI

def test_request_uri_excludes_scheme_and_host(run):
    result = run("-v", "hello")
    assert result.returncode == 0, result.stderr
    assert "1008" in result.stdout
    assert "1010" not in result.stdout


def test_base_uri_without_path_requests_root(run):
    result = run("-v", "--base-uri", "http://example.com", "hello")
    assert "1009" in result.stdout
    assert "1010" not in result.stdout
