# SBOM comparison across generators, versions, formats and inputs

Run of 2026-11-18 (UTC), sbomcheck 0.5.1 (recomputed from the runs 0.5.0 used), on the 62 SBOMs of [`../real_cases/`](../real_cases/README.md):
syft 1.57.1, trivy 0.76.2, cdxgen 12.8.6 and 13.8.0 on six projects; ORT 99.0.0 and ScanCode.io 38.2.0
on four. Every input is the commit pinned in
[`1_analysis_object/sbomcheck/manifest.tsv`](../../../../1_analysis_object/sbomcheck/manifest.tsv).

```bash
./pipeline_harness/sbomcheck/run.sh evaluate compare [RUN_DIR ...]     # all pairs of all projects
./pipeline_harness/sbomcheck/run.sh compare a.json b.json               # two SBOMs, with the evidence
```

**What this measures.** How far two SBOMs of the same software agree on the components they list.
Neither side is ground truth. A component listed by one side only is not called missing or wrong,
and nothing here says which generator is right.

## How two SBOMs are compared

Both documents are read into sbomcheck's format-neutral model, so CycloneDX and SPDX are compared
field by field. Three kinds of entry are left out and counted separately:

- **the described component**: generators name it after the input, often a temporary path;
- **CycloneDX entries of type `file`**: SPDX 2.3 keeps files apart from packages;
- **entries with neither a name nor a package URL**: they cannot be matched.

A package listed several times is one component; its repeats are counted, and every place is kept.
"The same package" is the same package URL type, namespace and name at the same version, or,
without a package URL, the same name and version. The version is the component's own, else the one
in its package URL.

Components are matched one to one, in four passes:

| Pass | Same package URL (type, namespace, name) | Same name | Same version | Counts |
|---|---|---|---|---|
| 1 | yes | | yes | 1 |
| 2 | | yes | yes | 1 |
| 3 | yes | | no, or stated on one side only | ½ |
| 4 | | yes | no, or stated on one side only | ½ |

Normalization:
- names are compared without case;
- package URLs are compared as normalized by packageurl-python, without qualifiers;
- `v1.2.3` equals `1.2.3`.

Two sides that both state no version agree. Passes 2 and 4 pair by name only where a side has no
valid package URL. Two components whose package URLs name different packages (another type,
namespace or name) stay two packages: `pkg:npm/debug` and `pkg:pypi/debug`,
`pkg:maven/org.apache/core` and `pkg:maven/org.other/core`.

**Similarity**

    S = (pairs that agree on the version + ½ · other pairs) / (|A| + |B| − pairs)
      = O · (1 + V) / 2

| Symbol | Meaning |
|---|---|
| O = pairs / union | package overlap, versions ignored |
| V = agreeing pairs / pairs | version agreement among the shared packages |

S is a Jaccard index in which a version disagreement counts half:
- it is symmetric;
- it is 1 exactly when both sides list the same packages at the same versions;
- it is 0 when they share no package.

O and V are reported with S so that the two causes of a low value stay apart. So is the share of
pairs whose package URLs agree.

**Which projects count.** A project counts for a pair only when both runs succeeded:
- the generator wrote an SBOM;
- sbomcheck could read it;
- it lists at least one component that takes part.

Every other case is a row in `pairs.csv` with the reason and no numbers. Most of these are trivy and
ScanCode.io finding nothing in the C projects.

Runs are found from their `status.json`, so a failed run is such a row too, with its step and error.
Repeated runs of one project with the same generator, version, format, kind of input and source
snapshot (input SHA-256 or tree digest) count as one: the latest that completed with an SBOM, or the
latest run when none did. Two runs of the same kind of input with different snapshots are not
compared. Runs of different kinds of input record identities that differ by their form and are
compared as before. A project counts once per pair.

Each pair is summarized two ways:

| Summary | Weighting | Use |
|---|---|---|
| Mean S | each project equally | the headline |
| Pooled S | by component count (all pairs, all unions) | dominated by the large Go project ekuiper |

## Results

### The same generator in two formats

| Generator | Projects | Mean S | Per project |
|---|---|---|---|
| syft 1.57.1 | 6 | 1.000 | all 1.000 |
| trivy 0.76.2 | 2 | 1.000 | all 1.000 |
| ORT 99.0.0 (checkout and archive) | 4 | 0.963 | ekuiper 0.958, fledge 0.989, ocre-runtime 0.909, openleadr-rs 0.997 |
| ScanCode.io 38.2.0 | 3 | 0.024 | ekuiper 0.003, fledge 0.062, openleadr-rs 0.007 |

syft and trivy write the same packages in both formats. The comparison finds no difference, so
reading both formats into one model loses or invents nothing on these documents.

ScanCode.io does not write the same content in both formats. For ekuiper, its SPDX output has
2,600 packages, connected by 2,592 `DEPENDENCY_OF` relationships; its CycloneDX output has 7
components.

### Two versions of one generator

cdxgen, CycloneDX, 12.8.6 against 13.8.0: mean S 0.784, pooled 0.887.

| Project | S | Components 12.8.6 / 13.8.0 | Shared | Only in 13.8.0 |
|---|---|---|---|---|
| client-sdk-fidoiot | 1.000 | 3 / 3 | 3 | 0 |
| ekuiper | 0.908 | 453 / 457 | 433 | 24 |
| fledge | 0.951 | 79 / 82 | 79, of them 2 with a version on one side only | 3 |
| nanomq | 0.900 | 36 / 40 | 36 | 4 |
| ocre-runtime | 0.778 | 21 / 27 | 21 | 6 |
| device-sdk-c | 0.167 | 3 / 18 | 3 | 15 |

13.8.0 keeps every component 12.8.6 lists and adds some, with one qualification: on ekuiper it
writes 20 Go module paths in lower case (`pkg:golang/github.com/azure/...` where 12.8.6 writes
`github.com/Azure/...`). The names are the same, but the package URLs differ, so those components
are not paired (see below). The low mean comes from the small C projects, where a few additions
weigh heavily.

### One generator on different inputs (ORT 99.0.0)

Git checkout against source archive: S = 1.000 on all four projects, in both formats.

The plain directory (fledge only) scores 0.983 in CycloneDX and 0.983 in SPDX. All 87 packages are
shared; three differ in version. With a commit to read (checkout, or an archive that records one),
ORT versions the project's own subprojects by commit id. In the plain directory there is no commit,
so the version is empty. This is the behaviour the source version control context of release 0.4.1
records in the report.

### Different generators, CycloneDX, source archive (mean S, number of projects)

| | cdxgen 13.8.0 | ORT 99.0.0 | ScanCode.io 38.2.0 | syft 1.57.1 | trivy 0.76.2 |
|---|---|---|---|---|---|
| cdxgen 12.8.6 | 0.784 (6) | 0.049 (3) | 0.001 (2) | 0.474 (6) | 0.509 (2) |
| cdxgen 13.8.0 | | 0.048 (3) | 0.007 (2) | 0.446 (6) | 0.550 (2) |
| ORT 99.0.0 | | | 0.001 (3) | 0.076 (3) | 0.074 (2) |
| ScanCode.io 38.2.0 | | | | 0.001 (2) | 0.006 (2) |
| syft 1.57.1 | | | | | 0.634 (2) |

SPDX is in `summary.csv`. For syft and trivy it is identical to CycloneDX.

What drives these values:
- syft, trivy and cdxgen agree most on ekuiper, whose Go modules all three read. Pooled S, which
  ekuiper dominates, is 0.72 to 0.81.
- Letter case in Go module paths: trivy and cdxgen 13.8.0 write them in lower case, syft and
  cdxgen 12.8.6 as the module declares them. 20 modules of ekuiper then have the same name but
  package URLs that differ in case; they are not paired. This lowers five ekuiper pairs by
  about 0.08 (syft against trivy 0.909 to 0.830).
- ORT shares few packages with the others on these projects. For ekuiper it lists 24 components
  against syft's 452; for fledge, GitHub workflows as `pkg:githubaction` packages.
- ScanCode.io's CycloneDX output lists only a handful of packages.

Low agreement says the generators report different things for the same commit. It does not say
which report is complete.

## Files

| File | Content |
|---|---|
| `pairs.csv` | one row per project and pair: status, reason when not counted, S, O, V, package URL agreement, component and pair counts |
| `summary.csv` | one row per pair: projects counted and not counted, mean, minimum, maximum and pooled S, S per project |
| `environment.json` | sbomcheck and Python version, number of runs and pairs |

The SBOMs themselves are not committed; they are in the run directories named above. For any pair,
`sbomcheck compare` writes `compare.json` with every pair, every unmatched component and the place
of each in its document.
