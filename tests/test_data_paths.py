from pathlib import Path

from main import _default_vuln_list_path


def test_default_vulnerability_database_is_seeded_in_user_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))

    result = Path(_default_vuln_list_path())

    assert result == tmp_path / "farhan-shot" / "vulnwsc.txt"
    assert result.is_file()
    assert result.read_text(encoding="utf-8") == (
        Path(__file__).resolve().parents[1] / "assets" / "vulnwsc.txt"
    ).read_text(encoding="utf-8")
