import signal

from main import _process_failure_message


def test_process_failure_reports_segmentation_fault_signal():
    assert _process_failure_message("pixiewps", -signal.SIGSEGV) == (
        "pixiewps was terminated by SIGSEGV"
    )


def test_process_failure_reports_regular_exit_status():
    assert _process_failure_message("wpa_supplicant", 2) == (
        "wpa_supplicant exited with status 2"
    )
