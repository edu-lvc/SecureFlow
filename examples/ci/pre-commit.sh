#!/bin/sh
# Copy to .git/hooks/pre-commit and make it executable.
# Blocks a commit while the project settings of an AI agent contain a failure.
exec secureflow audit-agent --path . --fail-on fail
