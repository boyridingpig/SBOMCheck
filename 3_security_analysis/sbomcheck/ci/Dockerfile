# NOT VERIFIED. This image has not been built or run: no Docker daemon was available when sbomcheck
# was integrated. The supported entry point is pipeline_harness/sbomcheck/run.sh.
#
# Build from the repository root:
#   docker build -f 3_security_analysis/sbomcheck/ci/Dockerfile -t sbomcheck .
#   docker run --rm -v "$PWD:/work" sbomcheck check /work/sbom.json --out-dir /work/sbomcheck-report
#   docker run --rm -v "$PWD:/work" sbomcheck check /work/app.tar.gz \
#       --tool syft --version 1.57.2 --format cyclonedx --out-dir /work/sbomcheck-report
#
# Syft and Trivy are downloaded on first use. cdxgen is not available in this image: it needs a
# Node.js version that the base image does not provide.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY 3_security_analysis/sbomcheck /opt/sbomcheck
RUN pip install --no-cache-dir /opt/sbomcheck
WORKDIR /work
ENTRYPOINT ["sbomcheck"]
