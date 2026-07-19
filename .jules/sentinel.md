## 2025-02-12 - Command Injection via shell=True
**Vulnerability:** Found multiple instances where `subprocess.run(cmd, shell=True)` and `subprocess.Popen(cmd, shell=True)` are used with unsanitized variables, such as `self.interface`, `self.tempconf`, `bssid`, `ssid` which could be maliciously crafted, especially `ssid` since it is parsed from potentially untrusted APs.
**Learning:** Using `shell=True` with string formatting on variables opens up command injection vulnerabilities.
**Prevention:** Avoid `shell=True` wherever possible by using arrays of command arguments (`['cmd', 'arg1', 'arg2']`).
