
## 2024-05-18 - Optimize WPSpin object instantiation and MAC formatting
**Learning:** Instantiating complex objects (like `NetworkAddress`) repeatedly inside algorithm generator loops, and using slow string operations like `hex()` and `zfill()` for formatting in hot code paths, significantly degrade performance.
**Action:** Lift object instantiation outside of loops to reuse instances, and replace slow string manipulation with fast f-string formatting (`f'{mac:012X}'`).
