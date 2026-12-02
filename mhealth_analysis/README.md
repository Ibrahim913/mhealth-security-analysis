# mHealth Security and Privacy Analysis

This repository contains a manifest-focused Android mHealth security and
privacy analysis pipeline. APK datasets and generated reports are not included;
provide your own authorized APK archives when running the analysis.

## Project plan

| Stage | Status | Scope |
|---|---|---|
| APK inventory and manifest review | Implemented | Analyze APKs from ZIP archives without installing or running them. Record package/version/SDK metadata, requested permissions, selected manifest security settings (including whether values are explicit or defaults), and exported-component review indicators. |
| Reproducible evidence reports | Implemented | Emit JSON and CSV reports with APK SHA-256 digests, explicit parsing failures, and analysis limitations. |
| DEX and third-party-library review | Planned | Identify SDKs and inspect code-level data sources/sinks; requires a separately validated static-analysis pass. |
| Privacy-policy analysis | Planned - blocked by DEX/SDK evidence | Collect policy text only from official app/developer or in-app sources, preserve a timestamped copy and provenance, extract data categories and sharing/retention claims, and compare them against independently validated manifest permissions and code/SDK evidence. Classify each comparison as aligned, conflict, insufficient evidence, or policy unavailable; do not infer noncompliance from a policy or permission alone. Deliver a per-app JSON/CSV review record with source URL, policy date/version, collection/sharing statements, evidence references, reviewer confidence, and limitations. |
| Runtime assessment | Planned | Exercise selected apps only in an isolated, authorized test environment; compare observed behavior with static evidence. APKs are not launched by this pipeline. |
| Evidence review and framework mapping | Planned | Validate findings manually and map substantiated evidence to relevant HIPAA safeguards only where applicability is established. This tool does not determine legal compliance. |

The current implementation is a safe, manifest-focused first pass—not a full
reproduction of every analysis stage in the paper. Its indicators are leads for
review, not vulnerability findings or compliance judgments.

## Setup

The original detector supports Python 3.8 or newer. The mHealth analyzer needs
Python 3.9 or newer because its optional Android parser dependency does not
support Python 3.8. Install that optional dependency with:

```powershell
python -m pip install -r mhealth_analysis\requirements-mhealth.txt
```

Or install the package with its mHealth extra from the project root:

```powershell
python -m pip install ".[mhealth]"
```

## Analyze APK archives

From the project root, pass one or more ZIP archives that contain `.apk` files:

```powershell
python -m mhealth_analysis `
  "Healthcare_APKs-20261027T104757Z-1-001.zip" `
  "Healthcare_APKs-20261027T104757Z-1-002.zip" `
  --json-out "mhealth_analysis\reports\manifest_report.json" `
  --csv-out "mhealth_analysis\reports\manifest_report.csv"
```

The installed command can be used in place of `python -m mhealth_analysis`:

```powershell
mhealth-scan "Healthcare_APKs-20261027T104757Z-1-001.zip" `
  "Healthcare_APKs-20261027T104757Z-1-002.zip" `
  --json-out "mhealth_analysis\reports\manifest_report.json" `
  --csv-out "mhealth_analysis\reports\manifest_report.csv"
```

Generate a formatted PDF summary from the JSON report:

```powershell
python mhealth_analysis\generate_pdf_report.py
```

By default, this reads `mhealth_analysis\reports\manifest_report.json` and
writes `mhealth_analysis\reports\project_analysis_report.pdf`. Use
`--input-json` and `--output-pdf` to choose different paths.
Generated reports are not committed to the repository.

The default per-APK uncompressed size limit is 512 MiB and can be changed with
`--max-apk-size-mb`. Reports contain potentially sensitive permission
declarations, debuggable/backup/cleartext manifest settings, and component-access
declarations that may merit review. APKs are streamed to temporary files one at
a time; the archives are not unpacked into the repository.

## Interpreting results

- A declared permission is not evidence that the app actually accessed or
  transmitted the corresponding data.
- An exported component may be intentional; whether it is protected depends on
  its permission and app design.
- `review_flags` identify manifest conditions to investigate. They are not a
  severity score.
- Parsing errors and skipped oversized APKs are reported instead of being
  treated as clean results.
- This pass does not inspect DEX data flows, runtime traffic, SDK behavior,
  privacy-policy text, HIPAA applicability, or legal compliance.

## Tests

From the project root:

```powershell
.\.venv\Scripts\python.exe -m unittest discover `
  -s mhealth_analysis\tests -p "test_*.py"
```
