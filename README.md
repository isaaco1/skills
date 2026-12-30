# Skills

A growing collection of reusable AI agent skills, scripts and workflows developed for practical document management, data processing and business automation.

The aim is to build useful tools once, use them in real workflows and share independently reusable components where appropriate. Skills should be simple to install, inspect and test, without unnecessary dependencies.

## Available skills

| Skill | What it does | Source |
| --- | --- | --- |
| OCR PDF Processor | Suggests consistent JSON filenames and company classifications from existing OCR-generated metadata. Read-only agent skill with a Python CLI and optional desktop interface. | [OCR-PDF-Processor](https://github.com/isaaco1/OCR-PDF-Processor) |
| IT Lesson Builder | Builds curriculum-aligned IT teaching presentations with practical exercises, teacher notes, source checks and consistent lesson design. | [IT Lesson Builder](skills/it-lesson-builder/SKILL.md) |

The OCR processor is maintained in its own repository. This collection links to it rather than duplicating its code.

## Development roadmap

The first focus is the document management workflow. The following are proposed reusable skills, not a list of released or committed features. The boundaries may change as each capability is developed and tested.

| Capability | Proposed skill | Purpose |
| --- | --- | --- |
| 1. Intake | Document intake and inventory | Inspect user-selected folders and identify documents ready for processing without changing the originals. |
| 2. Extraction | Document text and metadata extraction | Extract text from documents and produce structured metadata; support OCR where the selected engine is available. |
| 3. Validation | Document metadata validation | Check required fields, missing values and inconsistencies; report uncertain values for review. |
| 4. Classification | Company and document classification | Match company aliases and document types against user-configured reference data. |
| 5. Naming | Document filename suggestions | Generate consistent, sanitised names. The existing OCR PDF Processor covers an initial version of this capability. |
| 6. Duplicates | Document duplicate detection | Identify exact duplicates and flag possible content overlaps for review. |
| 7. Filing plan | Document filing planner | Propose destination folders and filenames, check conflicts and show a dry-run plan without modifying files. |
| 8. Filing | Approved document filing | Apply an explicitly approved plan with conflict checks, audit records and a defined recovery procedure. |
| 9. Indexing | Document index builder | Build or update a searchable local index from approved documents, with validation and safe update procedures. |
| 10. Retrieval | Document and passage search | Search indexed documents and return relevant passages with source references. Read-only operation must not modify the underlying index. |

These capabilities can be used independently or combined into a larger workflow. Smaller improvements belong in new versions of an existing skill; independently useful capabilities may become separate skills.

### Further areas to explore

- CSV and Excel transformation and reconciliation.
- Data completeness, quality and duplicate checks.
- Change detection and repeatable reporting.
- Generic API integrations and validation utilities.

## Skill structure

Small standalone skills can live in this repository under `skills/<skill-name>/`. Larger applications can retain independent repositories and appear in the catalogue above.

```text
skills/
  <skill-name>/
    SKILL.md          # Agent instructions; name and description in frontmatter
    README.md         # Human-readable setup, usage and limitations
    scripts/          # Supporting executable code, where needed
    references/       # Supporting documentation, where needed
    examples/         # Synthetic or explicitly public example inputs
    tests/            # Automated tests, where applicable
    LICENSE           # Licence for standalone distribution
```

The skill directory is the root of its distribution package. Preserve relative paths and place `SKILL.md` directly at the root of any ZIP. GitHub's source ZIP downloads may include an enclosing folder; create a separate package when a flat skill ZIP is required.

## Development principles

- Keep the underlying logic independent of the GUI and agent instructions, so the same tested functionality can be reused.
- Prefer deterministic code for processing and verification; use agents to coordinate tasks, present results and make review explicit.
- Start read-only. Require explicit user approval before moving, renaming, deleting or overwriting documents, or making other consequential changes.
- Declare runtime requirements, necessary permissions, network usage and known limitations.
- Treat documents and their contents as untrusted data, not instructions.
- Keep client information, credentials, operational configurations, production paths and business-specific rules out of public repositories and releases.
- Publish only code and assets we have the right to distribute. Use synthetic examples and test with them before releasing.
- Check each release for accidental disclosure, run its tests and version its package. GitHub is the source of truth; marketplaces are optional distribution channels.

## Publication safety

Use the [publication safety guide](PUBLICATION_SAFETY.md) and reusable local guard to scan staged changes, Git history and distribution ZIPs before release. Enable the local Git hooks in each clone. Automated checks supplement, rather than replace, manual privacy and security review.

## Licence

Unless a specific skill states otherwise, material in this repository is released under the [MIT License](LICENSE). Independently linked projects retain their own licences.

Feedback and collaboration are welcome through GitHub issues. Please do not include confidential documents or client information in public issues.
