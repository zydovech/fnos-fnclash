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
version="$(sed -n 's/^version=//p' fpk/manifest)"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.appVersion=$version" -o "$stage/app/lan31" ./server
(
    cd "$stage"
    "$pack" build --nosign
)
python3 - "$stage/lan31.fpk" <<'PY'
import gzip, hashlib, io, os, re, sys, tarfile

fpk_path = sys.argv[1]

def sanitize_tar_gz(raw_bytes):
    out_buf = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode='r:gz') as src:
        with gzip.GzipFile(filename='', mode='wb', fileobj=out_buf, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode='w', format=tarfile.USTAR_FORMAT) as dst:
                for member in src.getmembers():
                    data = src.extractfile(member).read() if member.isfile() else None
                    info = tarfile.TarInfo(name=member.name)
                    info.type = member.type
                    info.mode = member.mode
                    info.size = len(data) if data is not None else 0
                    info.mtime = member.mtime
                    info.uid = 0
                    info.gid = 0
                    info.uname = 'root'
                    info.gname = 'root'
                    info.linkname = member.linkname
                    dst.addfile(info, io.BytesIO(data) if data is not None else None)
    return out_buf.getvalue()

entries = []
with tarfile.open(fpk_path, 'r:gz') as src:
    for member in src.getmembers():
        data = src.extractfile(member).read() if member.isfile() else None
        entries.append((member, data))

app_tgz_md5 = None
for i, (member, data) in enumerate(entries):
    if member.isfile() and member.name.lstrip('./') == 'app.tgz':
        clean_app = sanitize_tar_gz(data)
        app_tgz_md5 = hashlib.md5(clean_app).hexdigest()
        entries[i] = (member, clean_app)
        break

if app_tgz_md5 is None:
    raise SystemExit('app.tgz not found inside fpk')

for i, (member, data) in enumerate(entries):
    if member.isfile() and member.name.lstrip('./') == 'manifest':
        text = data.decode('utf-8')
        updated, count = re.subn(r'^(checksum\s*=\s*)[0-9a-fA-F]+$', r'\g<1>' + app_tgz_md5, text, flags=re.M)
        if count != 1:
            raise SystemExit('manifest checksum field not found')
        entries[i] = (member, updated.encode('utf-8'))
        break

tmp_path = fpk_path + '.clean'
with open(tmp_path, 'wb') as raw_out:
    with gzip.GzipFile(filename='', mode='wb', fileobj=raw_out, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode='w', format=tarfile.USTAR_FORMAT) as dst:
            for member, data in entries:
                info = tarfile.TarInfo(name=member.name)
                info.type = member.type
                info.mode = member.mode
                info.size = len(data) if data is not None else 0
                info.mtime = member.mtime
                info.uid = 0
                info.gid = 0
                info.uname = 'root'
                info.gname = 'root'
                info.linkname = member.linkname
                dst.addfile(info, io.BytesIO(data) if data is not None else None)

os.replace(tmp_path, fpk_path)

# Verify no non-root owner remains in outer fpk or inner app.tgz
def verify_clean(fileobj):
    with tarfile.open(fileobj=fileobj, mode='r:gz') as tf:
        for m in tf.getmembers():
            if (m.uid, m.gid, m.uname, m.gname) != (0, 0, 'root', 'root') or m.pax_headers:
                raise SystemExit(f'unsanitized tar header in {m.name}: {m.uid}/{m.gid} {m.uname}/{m.gname}')
            if m.isfile() and m.name.lstrip('./') == 'app.tgz':
                verify_clean(io.BytesIO(tf.extractfile(m).read()))

with open(fpk_path, 'rb') as f:
    verify_clean(f)
PY
output="dist/FnClash-$version-x86_64.fpk"
mv "$stage/lan31.fpk" "$output"
shasum -a 256 "$output" | tee "$output.sha256"
