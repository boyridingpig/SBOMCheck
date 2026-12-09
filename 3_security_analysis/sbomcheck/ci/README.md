# Optional CI material (not verified)

| File | What it is | Status |
|---|---|---|
| `Dockerfile` | Image whose entry point is `sbomcheck` | Not built, not run |
| `github-workflow.example.yml` | GitHub Actions job that calls the harness | Not run |

Neither file is needed to use the tool. The entry point that was tested is
[`pipeline_harness/sbomcheck/run.sh`](../../../pipeline_harness/sbomcheck/README.md).
