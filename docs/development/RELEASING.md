# Release checklist

Only a maintainer publishes a release. Nothing in the repository creates a tag or a release by itself.

1. Set the version in `secureflow_gate/__init__.py`, `pyproject.toml`, `SKILL.md`,
   `references/agent-compatibility.md`, `skill/.claude-plugin/plugin.json` and `README.md`. A test
   compares them.
2. Replace "Unreleased" in `CHANGELOG.md` with the date.
3. Check the pinned tag in `examples/ci/` and `integrations/github-actions/`.
4. Run the checks in [Testing](../testing.md), and `claude plugin validate .` for the plugin.
5. Merge to `main` and wait for the CI workflow.
6. Create the tag and the release:

   ```bash
   git tag -a v1.0.0 -m "SecureFlow 1.0.0"
   git push origin v1.0.0
   gh release create v1.0.0 --title "SecureFlow 1.0.0" --notes-file notes.md
   ```

7. Install the tag in a clean environment and run `secureflow demo`.

The notes must name what was not verified on live systems.
