## 2024-10-27 - Python Class Instantiation in Loops
**Learning:** Instantiating complex classes like `WPSVulnEngine` (which in turn instantiates `WPSpin` and loads CSV data) inside a loop can be a significant bottleneck in Python scripts. In this case, it was causing an O(N) overhead during network scanning table generation.
**Action:** Always check loops that iterate over external data (like scan results) for expensive object instantiations that can be safely cached or moved outside the loop.
