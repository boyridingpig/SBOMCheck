# demo-iot-gateway

A small, made-up IoT gateway project. It exists only so that the sbomcheck example flow has a
source tree to run an SBOM generator on. It is not a real product and is not meant to be built.

What it declares:

| File | Dependencies it names |
|---|---|
| `CMakeLists.txt` | OpenSSL through `find_package`; cJSON v1.7.18 through `FetchContent` |
| `tools/requirements.txt` | Three pinned Python packages used by the provisioning script |

Written for this repository; MIT, like the rest of sbomcheck.
