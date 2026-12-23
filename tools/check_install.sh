#!/usr/bin/env bash
# Install the wheel and the npm package as users do, and run them.
# Usage: tools/check_install.sh VERSION WHEEL NPM_TGZ
# The Release workflow runs it on the release files; the Tests workflow runs it
# on every pull request, so a broken install fails before a tag, not after.
set -euo pipefail
version=$1 wheel=$2 tgz=$3
temp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/akdbx-install.XXXXXX")

# Windows prints CRLF; command substitution strips only the LF.
check_version() {
  test "$("$@" --version | tr -d '\r')" = "$version"
}

python -m venv "$temp/clean"
if [ -d "$temp/clean/bin" ]; then bin=$temp/clean/bin; else bin=$temp/clean/Scripts; fi
# The wheel has no dependencies, so nothing is downloaded.
"$bin/python" -m pip install --quiet --no-index "$wheel"
check_version "$bin/akdbx"
"$bin/akdbx-browser-import" --help > /dev/null
skill=$temp/clean/share/akdbx/skills/akdbx
for file in SKILL.md agents/openai.yaml references/site-access.md references/target-fill.md \
            references/extension.md references/pairing-notifications.md; do
  test -s "$skill/$file"
done

prefix=$temp/npm-global
# ./ makes it a file path: npm reads "npm-dist/akdbx-X.tgz" as the GitHub repository npm-dist/akdbx-X.tgz.
case "$tgz" in /*|./*|[A-Za-z]:*) ;; *) tgz=./$tgz ;; esac
npm install --global --offline --prefix "$prefix" "$tgz"
if [ -d "$prefix/node_modules/akdbx" ]; then package=$prefix/node_modules/akdbx; else package=$prefix/lib/node_modules/akdbx; fi
export AKDBX_NPM_HOME=$temp/akdbx-npm
# The first run unpacks the programs; the second reuses them.
for _ in first second; do
  check_version node "$package/bin/akdbx.js"
done
node "$package/bin/akdbx-browser-import.js" --help > /dev/null
test -s "$AKDBX_NPM_HOME/venv/share/akdbx/skills/akdbx/SKILL.md"
rm -rf "$temp"
echo "akdbx $version installs and runs from the wheel and from npm"
