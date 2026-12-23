"""Unit tests for the fail-closed PostgreSQL test runner and UTF-8 reporting."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import run_postgres_tests as runner


def test_parse_junit_report_distinguishes_all_outcomes(tmp_path: Path) -> None:
    """JUnit parser separates passed, failed, skipped, and error outcomes accurately."""
    xml_path = tmp_path / "junit.xml"
    xml_path.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<testsuite name="pytest" tests="4" failures="1" errors="1" skipped="1">
  <testcase classname="tests.integration.test_db_postgres" name="test_pass" />
  <testcase classname="tests.integration.test_db_postgres" name="test_fail">
    <failure message="boom">assert 1 == 2</failure>
  </testcase>
  <testcase classname="tests.integration.test_db_postgres" name="test_err">
    <error message="collection error">ImportError</error>
  </testcase>
  <testcase classname="tests.integration.test_db_postgres" name="test_skip">
    <skipped message="missing URL" />
  </testcase>
</testsuite>
""",
        encoding="utf-8",
    )

    summary = runner.parse_junit_report(xml_path)
    assert summary.total == 4
    assert summary.passed == 1
    assert summary.failed == 1
    assert summary.errors == 1
    assert summary.skipped == 1
    assert summary.failed_nodes == ("tests.integration.test_db_postgres::test_fail",)
    assert summary.error_nodes == ("tests.integration.test_db_postgres::test_err",)
    assert summary.skipped_nodes == (
        "tests.integration.test_db_postgres::test_skip (missing URL)",
    )


def test_evaluate_final_exit_code_fails_on_skipped_zero_errors_or_failures() -> None:
    """Skipped PG tests, zero collected tests, failures, or errors never pass."""
    clean = runner.JUnitSummary(3, 3, 0, 0, 0, (), (), ())
    assert runner.evaluate_final_exit_code(pytest_exit_code=0, summary=clean) == 0

    skipped = runner.JUnitSummary(3, 2, 0, 1, 0, (), (), ("t::skip",))
    assert runner.evaluate_final_exit_code(pytest_exit_code=0, summary=skipped) != 0

    zero_tests = runner.JUnitSummary(0, 0, 0, 0, 0, (), (), ())
    assert runner.evaluate_final_exit_code(pytest_exit_code=0, summary=zero_tests) != 0

    errored = runner.JUnitSummary(1, 0, 0, 0, 1, (), ("t::err",), ())
    assert runner.evaluate_final_exit_code(pytest_exit_code=0, summary=errored) != 0

    failed = runner.JUnitSummary(1, 0, 1, 0, 0, ("t::fail",), (), ())
    assert runner.evaluate_final_exit_code(pytest_exit_code=1, summary=failed) == 1


def test_run_postgres_tests_fails_closed_without_urls_and_writes_utf8_no_bom(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing PostgreSQL test URLs write a UTF-8 (no BOM) FAIL report and exit 2."""
    for env_var in (
        "FINGUARD_BANK_TEST_POSTGRES_URL",
        "FINGUARD_BANK_TEST_MIGRATOR_URL",
        "FINGUARD_BANK_TEST_RUNTIME_URL",
    ):
        monkeypatch.delenv(env_var, raising=False)

    report_path = tmp_path / "postgres-test-report.txt"
    exit_code = runner.run_postgres_tests(report_path=report_path)

    assert exit_code == 2
    raw = report_path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert not raw.startswith(b"\xff\xfe")
    text = raw.decode("utf-8")
    assert "Status:            FAIL" in text
    assert "Final Exit Status: 2" in text
    assert "Passed:            0" in text
    assert "Errors:            1" in text


def test_run_postgres_tests_uses_bank_dir_and_rejects_skipped_pytest_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Runner invokes pytest with cwd=services/bank and fails when any test is skipped."""
    captured: dict[str, object] = {}

    monkeypatch.setattr(
        runner,
        "resolve_test_postgres_urls",
        lambda **_kw: SimpleNamespace(database_name="finguard_bank_test"),
    )

    def _fake_subprocess_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        captured["cmd"] = cmd
        captured["cwd"] = kwargs.get("cwd")
        junit_arg = next(part for part in cmd if part.startswith("--junitxml="))
        junit_file = Path(junit_arg.split("=", 1)[1])
        junit_file.write_text(
            """<?xml version="1.0" encoding="utf-8"?>
<testsuite name="pytest" tests="2" failures="0" errors="0" skipped="1">
  <testcase classname="tests.integration.test_db_postgres" name="test_ok" />
  <testcase classname="tests.integration.test_db_postgres" name="test_skipped">
    <skipped message="unconfigured" />
  </testcase>
</testsuite>
""",
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=0, stdout="1 passed, 1 skipped\n")

    monkeypatch.setattr(runner.subprocess, "run", _fake_subprocess_run)

    report_path = tmp_path / "pg-report.txt"
    exit_code = runner.run_postgres_tests(report_path=report_path)

    assert exit_code != 0
    assert Path(str(captured["cwd"])).resolve() == runner.BANK_DIR.resolve()
    text = report_path.read_text(encoding="utf-8")
    assert "Status:            FAIL" in text
    assert "Passed:            1" in text
    assert "Skipped:           1" in text
    assert "Final Exit Status: 1" in text
