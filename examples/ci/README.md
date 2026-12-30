# CI examples

Templates to copy. The test suite checks that their SecureFlow commands and options exist. The
workflows themselves were not run on GitHub or GitLab.

| File | Purpose |
| --- | --- |
| [github-assess.yml](github-assess.yml) | Assess the workspace in every pull request and keep the report |
| [github-code-scanning.yml](github-code-scanning.yml) | Send findings to GitHub code scanning (SARIF) |
| [github-firewall-review.yml](github-firewall-review.yml) | Preview firewall edit requests; fail if one is refused |
| [gitlab-ci.yml](gitlab-ci.yml) | Assess in GitLab |
| [pre-commit.sh](pre-commit.sh) | Stop a commit with unsafe agent settings |

The templates install the tag `v1.0.0`. Replace it with a full commit hash to pin the exact code.

- `--fail-on fail` blocks on failures. `--fail-on unverified` also blocks on open questions.
- `--fail-on new` blocks only on new findings. It needs the `.secureflow` directory of an earlier run;
  without it, every finding is new.
