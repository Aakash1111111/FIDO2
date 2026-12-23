import json
from pathlib import Path

from tools.fido_x.evaluate import parse_serial_log, summarize_metrics, validate_checks_csv, write_serial_outputs


def test_serial_parsing_and_summary(tmp_path: Path):
    log = tmp_path / "serial.log"
    log.write_text(
        "boot text\n"
        "EVT,BOOT_OK,phase=3,heap_free=341772,heap_min=341772\n"
        "METRIC,auth_ms,10.0,ms\n"
        "METRIC,auth_ms,14.0,ms\n"
        "METRIC,bad,not-a-number\n",
        encoding="utf-8",
    )
    metrics, events = parse_serial_log(log)
    assert len(metrics) == 2
    assert events[0]["event"] == "BOOT_OK"
    summary = summarize_metrics(metrics, events)
    assert summary["metrics"]["auth_ms"]["count"] == 2
    assert summary["metrics"]["auth_ms"]["mean"] == 12.0
    assert summary["boot_ok_count"] == 1

    outdir = tmp_path / "out"
    write_serial_outputs(log, outdir)
    assert (outdir / "metrics.csv").exists()
    assert (outdir / "events.json").exists()
    assert json.loads((outdir / "summary.json").read_text())["metric_sample_count"] == 2


def test_checks_csv_validation(tmp_path: Path):
    checks = tmp_path / "checks.csv"
    checks.write_text(
        "test,case,expected,observed,result\n"
        "registration,google,success,success,PASS\n"
        "authentication,google,success,success,PASS\n"
        "github,login,success,rejected,FAIL\n",
        encoding="utf-8",
    )
    summary = validate_checks_csv(checks)
    assert summary["row_count"] == 3
    assert summary["counts"]["PASS"] == 2
    assert summary["counts"]["FAIL"] == 1
