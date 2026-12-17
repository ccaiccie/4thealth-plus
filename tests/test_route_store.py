"""Route store (Network Lookup cache)."""

import json
import zlib

from app import route_store as rs
from app.config import Config
from app.inventory_store import _Conn


def _route(prefix="10.0.0.0/8", vdom="root", **extra):
    return {"ip_mask": prefix, "vdom": vdom, "type": "static", **extra}


def test_trim_route_keeps_only_fields_the_engine_reads_plus_parsed_prefix():
    full = {
        "ip_mask": "10.0.0.0/8",
        "network": "10.0.0.0/8",
        "prefix": "10.0.0.0/8",
        "vdom": "dmz",
        "type": "connect",
        "interface": "port1",
        "dev": "port1",
        "ifname": "port1",
        "gateway": "10.0.0.1",
        "nexthop": "10.0.0.1",
        "distance": 10,
        "metric": 0,
        "priority": 1,
        "uptime": "3d",
        "as_path": "65000 65001",
    }
    got = rs.trim_route(full)
    assert {k: v for k, v in got.items() if k not in ("_n", "_l")} == {
        k: full[k] for k in rs.ROUTE_FIELDS
    }
    assert got["_n"] == 10 << 24 and got["_l"] == 8
    assert rs.trim_route({"ip_mask": "1.0.0.0/8"})["ip_mask"] == "1.0.0.0/8"


def test_trim_route_omits_parsed_prefix_when_unparseable():
    got = rs.trim_route({"ip_mask": "garbage", "type": "static"})
    assert got == {"ip_mask": "garbage", "type": "static"}


def test_round_trip_and_age():
    rs.put_routes("A", "fw1", [_route(), _route("10.1.0.0/16", "dmz")])
    got = rs.get_adom("A")
    assert set(got) == {"fw1"}
    row = got["fw1"]
    assert [r["ip_mask"] for r in row["value"]] == ["10.0.0.0/8", "10.1.0.0/16"]
    assert row["status"] == "ok" and row["truncated"] is False
    assert 0 <= row["age_seconds"] < 5 and row["collected_at"]


def test_empty_routing_table_is_a_real_answer():
    rs.put_routes("A", "fw1", [])
    row = rs.get_adom("A")["fw1"]
    assert row["value"] == [] and row["status"] == "ok"


def test_never_collected_device_is_absent():
    rs.put_routes("A", "fw1", [_route()])
    assert "fw2" not in rs.get_adom("A")
    assert rs.get_adom("OTHER") == {}


def test_truncated_flag_round_trips():
    rs.put_routes("A", "fw1", [_route()], truncated=True)
    assert rs.get_adom("A")["fw1"]["truncated"] is True


def test_failed_refresh_keeps_previous_blob_and_records_error():
    rs.put_routes("A", "fw1", [_route()])
    before = rs.get_adom("A")["fw1"]["collected_at"]
    rs.mark_failed("A", "fw1", "No tunnel 80")
    row = rs.get_adom("A")["fw1"]
    assert row["status"] == "unreachable"
    assert row["error"] == "No tunnel 80"
    assert row["value"] == [_route()]
    assert row["collected_at"] == before


def test_failure_without_prior_blob_stores_nothing_usable():
    rs.mark_failed("A", "fw9", "boom")
    assert "fw9" not in rs.get_adom("A")


def test_successful_refresh_clears_error():
    rs.put_routes("A", "fw1", [_route()])
    rs.mark_failed("A", "fw1", "x")
    rs.put_routes("A", "fw1", [_route("10.9.0.0/16")])
    row = rs.get_adom("A")["fw1"]
    assert row["status"] == "ok" and row["error"] is None


def test_error_text_is_truncated():
    rs.put_routes("A", "fw1", [])
    rs.mark_failed("A", "fw1", "x" * 2000)
    assert len(rs.get_adom("A")["fw1"]["error"]) == 500


def test_delete_missing_devices():
    rs.put_routes("A", "fw1", [])
    rs.put_routes("A", "fw2", [])
    rs.put_routes("B", "fw3", [])
    assert rs.delete_missing_devices("A", {"fw1"}) == 1
    assert set(rs.get_adom("A")) == {"fw1"}
    assert set(rs.get_adom("B")) == {"fw3"}


def test_delete_missing_adoms():
    rs.put_routes("A", "fw1", [])
    rs.put_routes("B", "fw2", [])
    rs.delete_missing_adoms({"A"})
    assert rs.get_adom("B") == {}
    assert set(rs.get_adom("A")) == {"fw1"}


def test_max_age_seconds_follows_config(monkeypatch):
    monkeypatch.setattr(Config, "NETWORK_ROUTES_MAX_AGE_MINUTES", 45)
    assert rs.max_age_seconds() == 45 * 60.0


def test_blob_is_compressed_json():
    rs.put_routes("A", "fw1", [_route()] * 50)
    with _Conn(schema=rs._SCHEMA, schema_id=rs._SCHEMA_ID) as conn:
        blob = conn.execute("SELECT blob FROM device_routes").fetchone()[0]
    assert json.loads(zlib.decompress(blob)) == [_route()] * 50
