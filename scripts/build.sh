#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/.."
pack="$(command -v "${FNPACK:-fnpack}")" || {
    echo "Set FNPACK to the path to fnpack 1.3.4." >&2
    exit 1
}
if [[ "$pack" != /* ]]; then pack="$PWD/$pack"; fi
if [[ "$(uname -s)-$(uname -m)" == Darwin-arm64 ]]; then
    printf '%s  %s\n' 7ebe7f98fd4ace4be29991a4c5c7637de265740d6f19db2177d351e5ed307e6f "$pack" | shasum -a 256 -c -
fi
stage="$(mktemp -d "${TMPDIR:-/tmp}/lan31.XXXXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/app/ui/images" "$stage/config" "$stage/cmd" "$stage/wizard" dist
cp fpk/{manifest,ICON.PNG,ICON_256.PNG} "$stage/"
cp licenses/{LICENSE.FlClash,LICENSE.go-x,LICENSE.tweetnacl,LICENSE.yaml,NOTICE.yaml} "$stage/app/"
cp fpk/app/ui/config "$stage/app/ui/"
cp fpk/app/ui/images/icon_{64,256}.png "$stage/app/ui/images/"
cp fpk/config/{privilege,resource} "$stage/config/"
cp fpk/cmd/main "$stage/cmd/"
for hook in {install,upgrade,uninstall,config}_{init,callback}; do
    printf '#!/bin/bash\nexit 0\n' >"$stage/cmd/$hook"
done
chmod 755 "$stage/cmd/"*
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o "$stage/app/lan31" ./server
(
    cd "$stage"
    "$pack" build --nosign
)
version="$(sed -n 's/^version=//p' fpk/manifest)"
output="dist/lan31-$version-x86.fpk"
mv "$stage/lan31.fpk" "$output"
shasum -a 256 "$output" | tee "$output.sha256"
