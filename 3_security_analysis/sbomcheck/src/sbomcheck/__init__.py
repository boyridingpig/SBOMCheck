"""sbomcheck: check an SBOM against the NTIA 2021 and CISA 2026 minimum elements.

Two pipelines, chosen from the input:
  software archive or directory -> run the SBOM generator the user picked (tool, version, format),
                                   then check the SBOM it wrote
  SBOM (.json)                  -> check it directly
"""

__version__ = "0.5.12"
