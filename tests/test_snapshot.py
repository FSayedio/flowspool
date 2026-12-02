import copy
import json

import pytest

from flowspool.snapshot import SnapshotError, check_snapshot, parse_line, summarize


def test_hand_written_snapshots_are_valid(snapshot_lines):
    for line in snapshot_lines:
        snapshot = parse_line(line)
        assert snapshot["format"] == "flowsnap"


def test_example_in_format_document_is_valid():
    from conftest import ROOT

    text = (ROOT / "SNAPSHOT-FORMAT.md").read_text()
    start = text.index("```json\n") + len("```json\n")
    example = json.loads(text[start : text.index("```", start)])
    check_snapshot(example)


@pytest.fixture
def snapshot(snapshot_lines):
    return json.loads(snapshot_lines[0])


def test_unknown_fields_are_allowed(snapshot):
    snapshot["future_field"] = 1
    snapshot["flows"][0]["future_field"] = "x"
    check_snapshot(snapshot)


@pytest.mark.parametrize("field", ["time", "source", "flows", "interval"])
def test_missing_top_level_field(snapshot, field):
    del snapshot[field]
    with pytest.raises(SnapshotError, match=field):
        check_snapshot(snapshot)


@pytest.mark.parametrize("field", ["id", "age", "client", "app", "bytes_up", "ended"])
def test_missing_flow_field(snapshot, field):
    del snapshot["flows"][0][field]
    with pytest.raises(SnapshotError, match=field):
        check_snapshot(snapshot)


def test_boolean_is_not_a_number(snapshot):
    snapshot["flows"][0]["bytes_up"] = True
    with pytest.raises(SnapshotError, match="bytes_up"):
        check_snapshot(snapshot)


def test_wrong_format_name(snapshot):
    snapshot["format"] = "something-else"
    with pytest.raises(SnapshotError, match="not a flow snapshot"):
        check_snapshot(snapshot)


def test_newer_version_is_named(snapshot):
    snapshot["version"] = 2
    with pytest.raises(SnapshotError, match="version 2 is newer"):
        check_snapshot(snapshot)


def test_port_out_of_range(snapshot):
    snapshot["flows"][0]["server"]["port"] = 70000
    with pytest.raises(SnapshotError, match="port"):
        check_snapshot(snapshot)


def test_bad_byte_unit(snapshot):
    snapshot["source"]["bytes"] = "octets"
    with pytest.raises(SnapshotError, match="bytes"):
        check_snapshot(snapshot)


def test_not_json():
    with pytest.raises(SnapshotError, match="not valid JSON"):
        parse_line(b"{not json")


def test_summarize(snapshot):
    summary = summarize(snapshot)
    assert summary.flows == 2
    assert summary.ended == 1
    assert summary.packets == 61
    assert summary.top_apps[0] == ("TLS", 43000)
    assert summary.labeler == "nDPI 6.0.0"


def test_summarize_unlabelled(snapshot):
    other = copy.deepcopy(snapshot)
    for flow in other["flows"]:
        flow["app"] = ""
    assert summarize(other).top_apps[0][0] == "(unlabelled)"
