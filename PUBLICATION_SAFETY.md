# Publication safety

This conservative local guard catches common contact details, possible payment cards, UK postcodes and National Insurance numbers, common credential patterns, private references, unexpected file types, binary files, large files and unsafe archive paths. It is not a comprehensive data-loss-prevention system. Free-form names, medical or other sensitive text, obfuscated values and undocumented file formats can evade detection. Review code, fixtures and history manually before publication. Copyright notices and intentional public attribution are allowed; commit author identities are not inspected. Configure GitHub's private/noreply commit email if appropriate.

## Local setup (once per clone)

Requires Git and Python 3. From the repository root:

```sh
python -B -m unittest discover -s tests -v
python -B tools/publication_safety.py --history --show-paths
git config core.hooksPath .githooks
```

Do not replace existing hooks without first integrating their checks. The pre-commit hook scans the complete staged index; pre-push checks all commits reachable from the refs being pushed, including previously deleted files. Hooks must be enabled in each clone and can be bypassed (including by direct GitHub/API commits); they are not a guarantee. Use GitHub secret scanning and push protection as an additional layer for credentials.

## Private matching rules

Keep an external UTF-8 text file outside all public repositories, with one approved private name, client identifier or other confidential term per line. Do not publish that file, include it in a ZIP or pass its contents to the agent. Set the environment variable `PUBLICATION_PRIVATE_TERMS_FILE` to its path locally; the hooks use it automatically. For a client-derived skill, require this list and a manual owner review before publishing. The public CI deliberately uses no private list or secrets.

## Package check

Create a ZIP in a local working directory, then run:

```sh
python -B tools/publication_safety.py --zip path/to/skill.zip --show-paths
```

Publish only after a zero exit code and manual review. Exit 1 indicates findings; exit 2 indicates a scan error. A GitHub workflow is a secondary check, not prevention of exposure on public pushes. Use private development and review before the first public push. Do not use public pull requests to stage confidential material.

Default reports contain a hashed file locator, rule and line number only; use `--show-paths` locally when investigating. Do not post output with private paths or matched data to public issues or logs. A filename hash is not a substitute for removing sensitive material.

The guard intentionally blocks unsupported files rather than guessing what binary files contain. Add narrowly scoped formats only with appropriate scanners and review. Placeholder email addresses on reserved example domains are accepted. Unexpected results should be reviewed, not bypassed.

If a secret is exposed, rotate/revoke it immediately. Removing or reverting the file does not erase Git history or copies already downloaded. If personal information is exposed, follow the applicable incident response process.
