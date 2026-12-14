#!/bin/sh
# Build the pinned client resolver with the local response filter and ad blocker.
# Usage: sh build.sh /path/to/output-binary
set -eu
test "$#" -eq 1
target=$(realpath -m -- "$1")
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export CGO_ENABLED=0
export GOTOOLCHAIN=local GOWORK=off
export GOFLAGS=
export GOSUMDB=sum.golang.org
module=github.com/IrineSistiana/mosdns/v5
filter=github.com/AdguardTeam/urlfilter
filter_version=v0.21.0
cd "$work"
go mod download -json "$module@v5.3.4" >module.json
go mod download -json "$filter@$filter_version" >filter.json
src=$(python3 - <<'PY'
import json
from pathlib import Path
m = json.loads(Path("module.json").read_text())
if m.get("Sum") != "h1:Vj1TazzrdzCwJEF79GdFpAet6qMFC8a9JQOmHe9KlUM=":
    raise SystemExit("Unexpected upstream module checksum")
print(m["Dir"])
PY
)
filter_src=$(python3 - <<'PY'
import json
from pathlib import Path
m = json.loads(Path("filter.json").read_text())
if (m.get("Sum") != "h1:ThIxiP7yoaXt8JTEroGQeU5ftQSoFpUq+t1L+TIx2pA=" or
        m.get("GoModSum") != "h1:xoZ3AF5qpE9ngbbeSShY9hgVeyHtm9MdH5xH1u714Wg="):
    raise SystemExit("Unexpected urlfilter module checksum")
print(m["Dir"])
PY
)
cp -R -- "$src" source
cp -R -- "$filter_src" urlfilter
chmod -R u+w source urlfilter
# Fix urlfilter's $badfilter handling for multiple matching disabling rules.
python3 - <<'PY'
from pathlib import Path
p = Path("urlfilter/rules/match.go")
source = p.read_text(encoding="utf-8")
old = """\t\tfor _, badfilter := range badfilterRules {
\t\t\tfor _, rule := range rules {
\t\t\t\tif !badfilter.negatesBadfilter(rule) && !rule.IsOptionEnabled(OptionBadfilter) {
\t\t\t\t\tfilteredRules = append(filteredRules, rule)
\t\t\t\t}
\t\t\t}
\t\t}"""
new = """\tnextRule:
\t\tfor _, rule := range rules {
\t\t\tif rule.IsOptionEnabled(OptionBadfilter) {
\t\t\t\tcontinue
\t\t\t}
\t\t\tfor _, badfilter := range badfilterRules {
\t\t\t\tif badfilter.negatesBadfilter(rule) {
\t\t\t\t\tcontinue nextRule
\t\t\t\t}
\t\t\t}
\t\t\tfilteredRules = append(filteredRules, rule)
\t\t}"""
if source.count(old) != 1:
    raise SystemExit("Unexpected urlfilter badfilter implementation")
p.write_text(source.replace(old, new), encoding="utf-8")
PY
cd source
ipv6_package=plugin/executable/strip_ipv6hint
ad_package=plugin/matcher/ad_blocked
mkdir -- "$ipv6_package" "$ad_package"
cp -- "$here"/strip_ipv6hint*.go "$ipv6_package/"
cp -- "$here"/ad_blocked*.go "$ad_package/"
printf 'package main\nimport _ "%s/%s"\nimport _ "%s/%s"\n' \
    "$module" "$ipv6_package" "$module" "$ad_package" >awg_filter.go
go get "$filter@$filter_version"
go mod download
go mod verify
go mod edit -replace "$filter@$filter_version=../urlfilter"
go test -p 2 -mod=readonly "./$ipv6_package" "./$ad_package"
go build -p 2 -mod=readonly -trimpath -ldflags '-s -w -X main.version=v5.3.4+awg-ipv4dns.4' -o "$target" .
