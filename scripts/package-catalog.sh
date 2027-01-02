#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BASE_URL="https://github.com/ydddj/brideck-plugins/releases/download/v1.0.0"
OUT_DIR="dist"
ARCHES="linux/amd64,linux/arm64"
PLUGINS="cert-expiry-watch,dns-resolver-watch,http-endpoint-probe,pve-nag-guard,pve-node-health,host-disk-smart"
HOMEPAGE_BASE="https://github.com/ydddj/brideck-plugins/tree/main/plugins"

usage() {
  cat <<'EOF'
Usage: package-catalog.sh [options]

Options:
  --base-url <url>      HTTPS release download base URL (default: https://github.com/ydddj/brideck-plugins/releases/download/v1.0.0)
  --out-dir <dir>       Output directory for tar.gz, SHA256SUMS, and catalog.json (default: dist)
  --arches <list>       Comma-separated os/arch list (default: linux/amd64,linux/arm64)
  --plugins <list>      Comma-separated plugin IDs (default: cert-expiry-watch,dns-resolver-watch,http-endpoint-probe,pve-nag-guard,pve-node-health,host-disk-smart)
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base-url)
      BASE_URL="${2:-}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --arches)
      ARCHES="${2:-}"
      shift 2
      ;;
    --plugins)
      PLUGINS="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

BASE_URL="${BASE_URL%/}"
if [[ ! "${BASE_URL}" =~ ^https://[^/@[:space:]]+(/.*)?$ ]]; then
  echo "ERROR: --base-url must be a valid https:// URL without userinfo (got: ${BASE_URL})" >&2
  exit 2
fi

if [[ "${OUT_DIR}" = /* ]]; then
  OUT_PATH="${OUT_DIR}"
else
  OUT_PATH="${REPO_ROOT}/${OUT_DIR}"
fi

STAGE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/brideck-plugins-stage.XXXXXX")"
cleanup() {
  rm -rf "${STAGE_ROOT}"
}
trap cleanup EXIT

mkdir -p "${OUT_PATH}"
rm -f "${OUT_PATH}"/*.tar.gz "${OUT_PATH}/SHA256SUMS" "${OUT_PATH}/catalog.json"

IFS=',' read -r -a ARCH_LIST <<< "${ARCHES}"
IFS=',' read -r -a PLUGIN_LIST <<< "${PLUGINS}"

if [[ ${#ARCH_LIST[@]} -eq 0 || ${#PLUGIN_LIST[@]} -eq 0 ]]; then
  echo "ERROR: --arches and --plugins must be non-empty" >&2
  exit 2
fi

for raw_arch in "${ARCH_LIST[@]}"; do
  arch_trimmed="${raw_arch//[[:space:]]/}"
  if [[ ! "${arch_trimmed}" =~ ^[a-z0-9]+/[a-z0-9]+$ ]]; then
    echo "ERROR: invalid arch entry '${raw_arch}' (expected os/arch, e.g. linux/amd64)" >&2
    exit 2
  fi
done

echo "==> Packaging BriDeck external plugins"
echo "    out_dir  : ${OUT_PATH}"
echo "    base_url : ${BASE_URL}"
echo "    arches   : ${ARCHES}"
echo "    plugins  : ${PLUGINS}"

for raw_plugin in "${PLUGIN_LIST[@]}"; do
  plugin_id="${raw_plugin//[[:space:]]/}"
  plugin_dir="${REPO_ROOT}/plugins/${plugin_id}"
  if [[ ! -d "${plugin_dir}" ]]; then
    echo "ERROR: plugin directory not found: ${plugin_dir}" >&2
    exit 1
  fi
  if [[ ! -f "${plugin_dir}/plugin.command.json" || ! -f "${plugin_dir}/README.md" ]]; then
    echo "ERROR: missing plugin.command.json or README.md in ${plugin_dir}" >&2
    exit 1
  fi

  version="$(python3 - "${plugin_dir}/plugin.command.json" "${plugin_id}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
pid = sys.argv[2]
assert data["id"] == pid, f"manifest id mismatch: {data['id']} != {pid}"
assert data["api_version"] == 1, "api_version must be 1"
assert data["runtime"] == "command", "plugin.command.json runtime must be command"
assert data["entrypoint"] == f"bin/{pid}", f"unexpected entrypoint: {data['entrypoint']}"
assert data.get("default_enabled") is False, "default_enabled must be false"
assert "docker:prune_safe" not in data.get("requested_scopes", []), "forbidden scope docker:prune_safe"
print(data["version"])
PY
)"

  for raw_arch in "${ARCH_LIST[@]}"; do
    arch_trimmed="${raw_arch//[[:space:]]/}"
    goos="${arch_trimmed%/*}"
    goarch="${arch_trimmed#*/}"
    pkg_stage="${STAGE_ROOT}/${plugin_id}_${goos}_${goarch}"
    bin_path="${pkg_stage}/bin/${plugin_id}"
    archive_name="${plugin_id}_${version}_${goos}_${goarch}.tar.gz"
    archive_path="${OUT_PATH}/${archive_name}"

    mkdir -p "${pkg_stage}/bin"
    echo "--> Building ${plugin_id} v${version} (${goos}/${goarch})"
    (
      cd "${plugin_dir}"
      GOOS="${goos}" GOARCH="${goarch}" CGO_ENABLED=0 \
        timeout 180 go build -trimpath -ldflags "-s -w" -o "${bin_path}" "./cmd/${plugin_id}"
    )
    chmod 0755 "${bin_path}"

    if command -v file >/dev/null 2>&1; then
      file_desc="$(file -b "${bin_path}")"
      echo "    binary: ${file_desc}"
      if [[ "${goos}" == "linux" ]]; then
        if [[ "${file_desc}" != *"statically linked"* ]]; then
          echo "ERROR: binary is not statically linked: ${file_desc}" >&2
          exit 1
        fi
        if [[ "${file_desc}" != *"stripped"* || "${file_desc}" == *"not stripped"* ]]; then
          echo "ERROR: binary is not stripped: ${file_desc}" >&2
          exit 1
        fi
      fi
    fi

    cp "${plugin_dir}/plugin.command.json" "${pkg_stage}/plugin.json"
    cp "${plugin_dir}/README.md" "${pkg_stage}/README.md"
    chmod 0644 "${pkg_stage}/plugin.json" "${pkg_stage}/README.md"

    python3 -c '
import gzip, os, sys, tarfile

stage_dir, archive_path, plugin_id = sys.argv[1], sys.argv[2], sys.argv[3]
entries = [
    ("plugin.json", 0o644),
    (f"bin/{plugin_id}", 0o755),
    ("README.md", 0o644),
]

with open(archive_path, "wb") as raw_fh:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
        with tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for rel_path, mode in entries:
                full_path = os.path.join(stage_dir, rel_path)
                st = os.lstat(full_path)
                if not os.path.isfile(full_path) or os.path.islink(full_path):
                    raise RuntimeError(f"refusing non-regular file: {full_path}")
                ti = tarfile.TarInfo(name=rel_path)
                ti.size = st.st_size
                ti.mode = mode
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                ti.mtime = 0
                ti.type = tarfile.REGTYPE
                with open(full_path, "rb") as src_fh:
                    tf.addfile(ti, src_fh)
' "${pkg_stage}" "${archive_path}" "${plugin_id}"

    echo "    packed: ${archive_name}"
  done
done

echo "==> Generating SHA256SUMS and catalog.json (v1)"
python3 - "${REPO_ROOT}" "${OUT_PATH}" "${BASE_URL}" "${HOMEPAGE_BASE}" "${PLUGINS}" "${ARCHES}" <<'PY'
import datetime, hashlib, json, os, re, sys, tarfile

repo_root, out_dir, base_url, homepage_base, plugins_csv, arches_csv = sys.argv[1:7]
plugin_ids = sorted(p.strip() for p in plugins_csv.split(",") if p.strip())
arches = [a.strip() for a in arches_csv.split(",") if a.strip()]

sha_lines = []
catalog_plugins = []

for pid in plugin_ids:
    manifest_path = os.path.join(repo_root, "plugins", pid, "plugin.command.json")
    with open(manifest_path, "r", encoding="utf-8") as fh:
        m = json.load(fh)

    ver = m["version"]
    artifacts = {}
    for arch in arches:
        goos, goarch = arch.split("/", 1)
        fname = f"{pid}_{ver}_{goos}_{goarch}.tar.gz"
        fpath = os.path.join(out_dir, fname)
        with open(fpath, "rb") as afh:
            digest = hashlib.sha256(afh.read()).hexdigest()
        size_bytes = os.path.getsize(fpath)
        sha_lines.append((fname, digest))
        artifacts[arch] = {
            "url": f"{base_url}/{fname}",
            "sha256": digest,
            "size_bytes": size_bytes,
        }

    catalog_plugins.append({
        "id": m["id"],
        "name": m["name"],
        "version": ver,
        "api_version": m["api_version"],
        "description": m["description"],
        "runtime": "command",
        "capabilities": m["capabilities"],
        "requested_scopes": m["requested_scopes"],
        "homepage": f"{homepage_base}/{pid}",
        "artifacts": artifacts,
    })

sha_lines.sort(key=lambda item: item[0])
sha_path = os.path.join(out_dir, "SHA256SUMS")
with open(sha_path, "w", encoding="utf-8") as sfh:
    for fname, digest in sha_lines:
        sfh.write(f"{digest}  {fname}\n")

catalog = {
    "schema_version": 1,
    "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "plugins": catalog_plugins,
}
catalog_path = os.path.join(out_dir, "catalog.json")
with open(catalog_path, "w", encoding="utf-8") as cfh:
    json.dump(catalog, cfh, ensure_ascii=False, indent=2)
    cfh.write("\n")

# Deep verification of SHA256SUMS, tar archives, and catalog.json consistency.
sha_map = {}
hex64_re = re.compile(r"^[0-9a-f]{64}$")
with open(sha_path, "r", encoding="utf-8") as sfh:
    for line in sfh:
        line = line.strip()
        if not line:
            continue
        digest, fname = line.split("  ", 1)
        assert hex64_re.match(digest), f"invalid sha256 in SHA256SUMS: {digest}"
        sha_map[fname] = digest

with open(catalog_path, "r", encoding="utf-8") as cfh:
    loaded = json.load(cfh)

assert loaded["schema_version"] == 1, "catalog schema_version must be 1"
assert len(loaded["plugins"]) == len(plugin_ids), "catalog plugin count mismatch"

for entry in loaded["plugins"]:
    pid = entry["id"]
    ver = entry["version"]
    assert entry["runtime"] == "command", f"catalog runtime must be command for {pid}"
    assert entry["api_version"] == 1, f"catalog api_version must be 1 for {pid}"
    assert "docker:prune_safe" not in entry["requested_scopes"], f"forbidden scope in catalog for {pid}"
    for arch, art in entry["artifacts"].items():
        goos, goarch = arch.split("/", 1)
        expected_fname = f"{pid}_{ver}_{goos}_{goarch}.tar.gz"
        expected_url = f"{base_url}/{expected_fname}"
        assert art["url"] == expected_url, f"unexpected URL {art['url']}"
        assert hex64_re.match(art["sha256"]), f"invalid sha256 {art['sha256']}"
        assert sha_map.get(expected_fname) == art["sha256"], f"SHA256SUMS mismatch for {expected_fname}"
        fpath = os.path.join(out_dir, expected_fname)
        assert os.path.getsize(fpath) == art["size_bytes"], f"size_bytes mismatch for {expected_fname}"

        with tarfile.open(fpath, "r:gz") as tf:
            members = tf.getmembers()
            names = [m.name for m in members]
            assert set(names) == {"plugin.json", f"bin/{pid}", "README.md"}, f"unexpected tar members in {expected_fname}: {names}"
            for member in members:
                assert not member.name.startswith("/"), f"absolute path in {expected_fname}: {member.name}"
                assert ".." not in member.name.split("/"), f"path traversal in {expected_fname}: {member.name}"
                assert member.isreg(), f"non-regular tar entry in {expected_fname}: {member.name} (type={member.type})"
                assert not member.issym() and not member.islnk(), f"link entry forbidden in {expected_fname}: {member.name}"
                if member.name == f"bin/{pid}":
                    assert (member.mode & 0o777) == 0o755, f"binary mode must be 0755 in {expected_fname}"
                else:
                    assert (member.mode & 0o777) == 0o644, f"doc/manifest mode must be 0644 in {expected_fname}"
            manifest_raw = tf.extractfile("plugin.json").read()
            archived_manifest = json.loads(manifest_raw.decode("utf-8"))
            assert archived_manifest["id"] == pid
            assert archived_manifest["version"] == ver
            assert archived_manifest["runtime"] == "command"
            assert archived_manifest["entrypoint"] == f"bin/{pid}"
            assert archived_manifest.get("default_enabled") is False

print(f"OK: verified {len(sha_map)} tar.gz archive(s), SHA256SUMS, and catalog.json v1")
PY

echo "==> Verifying SHA256SUMS via sha256sum -c and inspecting tar entries"
(
  cd "${OUT_PATH}"
  sha256sum -c SHA256SUMS
  for archive in *.tar.gz; do
    echo "    tar -tzf ${archive}:"
    tar -tzf "${archive}" | sed 's/^/      /'
  done
)
