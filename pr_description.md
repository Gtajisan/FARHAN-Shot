🎯 **What:** The testing gap addressed
The `_snr_label` function in `main.py` lacked any tests. This is a pure mathematical calculation (calculating SNR from level and noise_floor) followed by conditionals, making it easy to unit test.

📊 **Coverage:** What scenarios are now tested
Parametrized tests have been added using `pytest` that cover:
- All conditional paths returning: `SNR:good`, `SNR:ok`, `SNR:low`, and `SNR:poor`.
- Tests using the default `noise_floor` of `-95`.
- Tests providing a custom `noise_floor`.

✨ **Result:** The improvement in test coverage
The `_snr_label` function is now fully covered with tests, ensuring its calculation and conditionals function correctly. This safety net will prevent regressions if the logic is altered in the future.
