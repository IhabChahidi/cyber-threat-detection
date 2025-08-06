# tests/test_main.py
from main import main


def test_main_with_invalid_num_events(monkeypatch, caplog):
    """
    Tests that main() handles a negative num_process_events gracefully.
    """
    monkeypatch.setattr(
        "sys.argv", ["main.py", "--num_process_events", "-1"])
    main()
    assert "Invalid input" in caplog.text


def test_main_with_path_traversal(monkeypatch, caplog):
    """
    Tests that main() prevents path traversal.
    """
    monkeypatch.setattr(
        "sys.argv", ["main.py", "--output_file", "../../../etc/passwd"])
    main()
    assert "Invalid output file path" in caplog.text


def test_main_happy_path(monkeypatch, tmp_path):
    """
    Tests the main script with valid arguments.
    """
    output_file = tmp_path / "output.jsonl"
    monkeypatch.setattr(
        "sys.argv", ["main.py", "--output_file", str(output_file)])
    main()
    assert output_file.exists()
