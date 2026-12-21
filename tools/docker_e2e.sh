#!/usr/bin/env bash
# End to end inside the image (read-only root, no capabilities, no network): the demo images are scanned against the
# demo OSV database, --fail-on sets the exit code, a demo measurement is summarised and rebuilt from its JSON, and the
# scanner's own image is scanned, with its package counts checked against dpkg-query and Python's own metadata.
# Needs Docker. Usage: tools/docker_e2e.sh [image]
set -euo pipefail
IMAGE="${1:-imgscan}"
VOL="imgscan-e2e-$$"
TMP="$(mktemp -d)"
trap 'docker volume rm -f "$VOL" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

[ "$(docker run --rm --entrypoint id "$IMAGE" -u)" != 0 ]   # not root
docker volume create "$VOL" >/dev/null
docker run --rm --user 0 -v "$VOL":/data --entrypoint chown "$IMAGE" 10001 /data

SECURE=(--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --network none)
RUN=(docker run --rm "${SECURE[@]}" -v "$VOL":/data "$IMAGE")
cat_file() { docker run --rm --entrypoint cat -v "$VOL":/data "$IMAGE" "$1" > "$2"; }
py() { docker run --rm --entrypoint python -v "$VOL":/data "$IMAGE" -c "$1"; }

"${RUN[@]}" demo /data/demo >/dev/null
out="$("${RUN[@]}" scan /data/demo/images/debian-app.tar /data/demo/images/debian-app-oci.tar --db /data/demo/osv --out /data/r 2>/dev/null)"
want='demo/debian-app:1.0: Debian GNU/Linux 12 (bookworm), 11 packages, 11 vulnerabilities (1 critical, 1 high), 5 secrets (3 in deleted files), 10 configuration findings'
[ "$(grep -cxF "$want" <<<"$out")" = 2 ]                      # the Docker archive and the OCI layout read the same
set +e; "${RUN[@]}" scan /data/demo/images/debian-app.tar --db /data/demo/osv --fail-on CRITICAL >/dev/null 2>&1; rc=$?; set -e
[ "$rc" = 1 ]
"${RUN[@]}" render /data/r/debian-app.json -o /data/r/again.md >/dev/null
cat_file /data/r/debian-app.md "$TMP/a.md"; cat_file /data/r/again.md "$TMP/b.md"
cmp "$TMP/a.md" "$TMP/b.md"                                     # the report is rebuilt exactly from the JSON

"${RUN[@]}" measure /data/demo/results --expected /data/demo/results/expected.json --out /data/m | grep -q '^1 images: imgscan 1, Trivy 0, Grype 0 findings'
cat_file /data/m/measure.md "$TMP/m.md"
grep -qF '| imgscan | 3/3 | 5/5 | 3/3 | 10/10 |' "$TMP/m.md"
cat_file /data/m/measure.png "$TMP/m.png"
[ "$(head -c 4 "$TMP/m.png" | tail -c 3)" = "PNG" ]

# the database mounted read-only, the way the real one is used
docker run --rm "${SECURE[@]}" -v "$VOL":/in:ro "$IMAGE" scan /in/demo/images/alpine-app.tar --db /in/demo/osv 2>/dev/null \
  | grep -qF 'demo/alpine-app:1.0: Alpine Linux v3.18, 4 packages, 1 vulnerabilities (0 critical, 0 high)'

# the scanner's own image: a real Debian image with Python packages
docker save "$IMAGE" -o "$TMP/self.tar"
chmod 755 "$TMP"; chmod 644 "$TMP/self.tar"                     # readable by the image's unprivileged user
docker run --rm "${SECURE[@]}" -v "$VOL":/data -v "$TMP":/img:ro "$IMAGE" scan /img/self.tar --json /data/self.json >/dev/null
deb_here="$(py "import json; print(json.load(open('/data/self.json'))['summary']['packages_by_kind'].get('deb', 0))")"
deb_dpkg="$(docker run --rm --entrypoint dpkg-query "$IMAGE" -W -f '${db:Status-Abbrev} ${Package}\n' | grep -cE '^[ih]i')"
py_here="$(py "import json; print(sum(1 for p in json.load(open('/data/self.json'))['packages'] if p['kind'] == 'python' and '/_vendor/' not in p['path']))")"   # pip's vendored copies are extra
py_meta="$(docker run --rm --entrypoint python "$IMAGE" -c "import importlib.metadata as m; print(len({d.metadata['Name'].lower() for d in m.distributions()}))")"
[ "$deb_here" = "$deb_dpkg" ] && [ "$deb_here" -gt 50 ]
[ "$py_here" = "$py_meta" ] && [ "$py_here" -gt 5 ]

set +e; "${RUN[@]}" scan /data/nope.tar >/dev/null 2>&1; rc=$?; set -e   # a missing file is exit code 2
[ "$rc" = 2 ]
echo "docker end-to-end: OK ($deb_here Debian and $py_here Python packages in the scanner's own image, as dpkg and Python count them)"
