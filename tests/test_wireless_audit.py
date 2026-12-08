import json

from main import _build_wireless_audit_report, _write_wireless_audit_report


def test_wireless_audit_reports_security_metadata_without_credentials(tmp_path):
    report = _build_wireless_audit_report(
        "wlan0",
        [
            {
                "BSSID": "AA:BB:CC:DD:EE:FF",
                "ESSID": "Lab Network",
                "Security type": "WPA2",
                "Level": -48,
                "Freq": 5180,
                "Channel": 36,
                "Band": "5G",
                "WPS": "2.0",
                "WPS2": True,
                "WPS locked": False,
                "WPA3": False,
            },
            {
                "BSSID": "11:22:33:44:55:66",
                "ESSID": "Open Lab",
                "Security type": "Open",
                "Level": -72,
                "Freq": 2412,
                "Channel": 1,
                "Band": "2.4G",
                "WPS": False,
                "WPS2": False,
                "WPS locked": False,
                "WPA3": False,
            },
        ],
    )

    assert report["scan_type"] == "non_associating_wireless_inventory"
    assert report["network_count"] == 2
    assert report["networks"][0]["findings"] == [
        {
            "severity": "info",
            "code": "WPS_ENABLED",
            "detail": "WPS is advertised; review whether it is needed and disable it when unused.",
        }
    ]
    assert any(
        finding["code"] == "OPEN_NETWORK"
        for finding in report["networks"][1]["findings"]
    )
    serialized = json.dumps(report).lower()
    assert "password" not in serialized
    assert '"pin"' not in serialized


def test_wireless_audit_report_is_written_as_json(tmp_path):
    report = _build_wireless_audit_report("wlan0", [])
    destination = tmp_path / "reports" / "wireless-audit.json"

    _write_wireless_audit_report(report, str(destination))

    saved = json.loads(destination.read_text(encoding="utf-8"))
    assert saved["network_count"] == 0
    assert saved["interface"] == "wlan0"
    assert list(destination.parent.iterdir()) == [destination]


from main import _channel_band_from_frequency


def test_modern_wifi_frequency_to_channel_mapping():
    assert _channel_band_from_frequency(2412) == (1, "2.4G")
    assert _channel_band_from_frequency(2484) == (14, "2.4G")
    assert _channel_band_from_frequency(5180) == (36, "5G")
    assert _channel_band_from_frequency(5935) == (2, "6G")
    assert _channel_band_from_frequency(5955) == (1, "6G")
    assert _channel_band_from_frequency(7115) == (233, "6G")
    assert _channel_band_from_frequency(8000) == (0, "?")
