import pytest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from main import _snr_label

@pytest.mark.parametrize("level, noise_floor, expected", [
    # Default noise floor (-95)
    (-70, -95, 'SNR:good'), # snr = 25
    (-60, -95, 'SNR:good'), # snr = 35
    (-80, -95, 'SNR:ok'),   # snr = 15
    (-75, -95, 'SNR:ok'),   # snr = 20
    (-87, -95, 'SNR:low'),  # snr = 8
    (-85, -95, 'SNR:low'),  # snr = 10
    (-88, -95, 'SNR:poor'), # snr = 7
    (-95, -95, 'SNR:poor'), # snr = 0

    # Custom noise floor
    (-65, -90, 'SNR:good'), # snr = 25
    (-75, -90, 'SNR:ok'),   # snr = 15
    (-82, -90, 'SNR:low'),  # snr = 8
    (-85, -90, 'SNR:poor'), # snr = 5
])
def test_snr_label(level, noise_floor, expected):
    assert _snr_label(level, noise_floor) == expected

@pytest.mark.parametrize("level, expected", [
    # Using the default parameter implicitly
    (-70, 'SNR:good'), # -70 - (-95) = 25
    (-80, 'SNR:ok'),   # -80 - (-95) = 15
    (-87, 'SNR:low'),  # -87 - (-95) = 8
    (-88, 'SNR:poor'), # -88 - (-95) = 7
])
def test_snr_label_default_noise_floor(level, expected):
    assert _snr_label(level) == expected
