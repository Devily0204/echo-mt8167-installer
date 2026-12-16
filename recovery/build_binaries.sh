#!/usr/bin/env bash
# Build all ARM static recovery helpers, upstream BusyBox (GPLv2),
# standalone open-source adbd (Apache-2.0), mini-Linux initramfs, and the
# self-contained third-party corresponding source archive.
#
# Prerequisites on Ubuntu/Debian:
#   sudo apt-get install -y gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf \
#       libc6-dev-armhf-cross linux-libc-dev-armhf-cross git make bzip2 curl python3
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${1:-$REPO_ROOT/build/recovery}"
CC="${ARM_CC:-arm-linux-gnueabihf-gcc}"
CXX="${ARM_CXX:-arm-linux-gnueabihf-g++}"
STRIP="${ARM_STRIP:-arm-linux-gnueabihf-strip}"
CROSS_PREFIX="${ARM_CROSS_COMPILE:-${CC%gcc}}"

BUSYBOX_VERSION="1.36.1"
BUSYBOX_TARBALL_NAME="busybox-${BUSYBOX_VERSION}.tar.bz2"
BUSYBOX_URLS=(
    "https://busybox.net/downloads/${BUSYBOX_TARBALL_NAME}"
    "https://sources.buildroot.net/busybox/${BUSYBOX_TARBALL_NAME}"
    "https://distfiles.alpinelinux.org/distfiles/v3.20/${BUSYBOX_TARBALL_NAME}"
)
BUSYBOX_SHA256="b8cc24c9574d809e7279c3be349795c5d5ceb6fdf19ca709f80cde50e47de314"

ADBD_REPO_URL="https://github.com/arduino/adbd.git"
ADBD_COMMIT="07f091cd595d61555bb857096532c8a9d7d81291"

mkdir -p "$OUT_DIR/bin" "$OUT_DIR/obj" "$OUT_DIR/src"

echo "== [1/4] Compiling static ARM crumpet-mtd / crumpet-ubi helpers =="
MTD_CFLAGS="-static -O2 -Wall -Wextra -Werror"
"$CC" $MTD_CFLAGS -o "$OUT_DIR/bin/crumpet-mtd"          "$REPO_ROOT/recovery/nand/crumpet-mtd.c"
"$CC" $MTD_CFLAGS -o "$OUT_DIR/bin/crumpet-bootchain"    -DCRUMPET_BOOTCHAIN_TOOL "$REPO_ROOT/recovery/nand/crumpet-mtd.c"
"$CC" $MTD_CFLAGS -o "$OUT_DIR/bin/crumpet-rollback-mtd" -DCRUMPET_ROLLBACK_TOOL  "$REPO_ROOT/recovery/nand/crumpet-mtd.c"
"$CC" $MTD_CFLAGS -o "$OUT_DIR/bin/crumpet-ubi"          "$REPO_ROOT/recovery/nand/crumpet-ubi.c"
"$CC" $MTD_CFLAGS -o "$OUT_DIR/bin/crumpet-rollback-ubi" -DCRUMPET_ROLLBACK_TOOL  "$REPO_ROOT/recovery/nand/crumpet-ubi.c"
"$STRIP" "$OUT_DIR"/bin/crumpet-* 2>/dev/null || true

echo "== [2/4] Building static ARM BusyBox ${BUSYBOX_VERSION} from upstream source (GPLv2) =="
if [[ -z "${BUSYBOX_TARBALL:-}" && -f "$REPO_ROOT/busybox/$BUSYBOX_TARBALL_NAME" ]]; then
    BUSYBOX_TARBALL="$REPO_ROOT/busybox/$BUSYBOX_TARBALL_NAME"
fi
BUSYBOX_TARBALL="${BUSYBOX_TARBALL:-$OUT_DIR/src/$BUSYBOX_TARBALL_NAME}"
if [[ ! -f "$BUSYBOX_TARBALL" ]]; then
    DOWNLOADED=0
    for url in "${BUSYBOX_URLS[@]}"; do
        echo "Downloading ${BUSYBOX_TARBALL_NAME} from ${url} ..."
        rm -f "$BUSYBOX_TARBALL.tmp"
        if curl -fsSL --connect-timeout 15 --max-time 90 --retry 2 -o "$BUSYBOX_TARBALL.tmp" "$url"; then
            if echo "${BUSYBOX_SHA256}  ${BUSYBOX_TARBALL}.tmp" | sha256sum -c - >/dev/null 2>&1; then
                mv "$BUSYBOX_TARBALL.tmp" "$BUSYBOX_TARBALL"
                DOWNLOADED=1
                break
            fi
            echo "WARNING: SHA-256 mismatch from ${url}, trying next mirror..." >&2
            rm -f "$BUSYBOX_TARBALL.tmp"
        else
            echo "WARNING: Failed to fetch from ${url}, trying next mirror..." >&2
            rm -f "$BUSYBOX_TARBALL.tmp"
        fi
    done
    if [[ "$DOWNLOADED" -ne 1 ]]; then
        echo "ERROR: Could not download verified ${BUSYBOX_TARBALL_NAME} from any mirror." >&2
        exit 1
    fi
fi
echo "${BUSYBOX_SHA256}  ${BUSYBOX_TARBALL}" | sha256sum -c -

BUSYBOX_BUILD="$OUT_DIR/busybox-build"
rm -rf "$BUSYBOX_BUILD"
mkdir -p "$BUSYBOX_BUILD"
tar -xjf "$BUSYBOX_TARBALL" -C "$BUSYBOX_BUILD" --strip-components=1
if [[ -f "$REPO_ROOT/busybox/busybox.config" ]]; then
    cp "$REPO_ROOT/busybox/busybox.config" "$BUSYBOX_BUILD/.config"
else
    make -C "$BUSYBOX_BUILD" ARCH=arm CROSS_COMPILE="$CROSS_PREFIX" defconfig >/dev/null
    python3 - "$BUSYBOX_BUILD/.config" <<'PY'
from pathlib import Path
import re, sys

cfg = Path(sys.argv[1])
text = cfg.read_text(encoding="utf-8")

def set_opt(content: str, key: str, value: str | None) -> str:
    pat = re.compile(rf"^(?:# {re.escape(key)} is not set|{re.escape(key)}=.*)$", re.M)
    repl = f"# {key} is not set" if value is None else f"{key}={value}"
    if pat.search(content):
        return pat.sub(repl, content, count=1)
    return content + "\n" + repl + "\n"

text = set_opt(text, "CONFIG_STATIC", "y")
# Linux 6.8+ kernel headers removed CBQ definitions used by BusyBox 1.36.1 tc.
text = set_opt(text, "CONFIG_TC", None)
text = set_opt(text, "CONFIG_FEATURE_TC_INGRESS", None)
# Avoid glibc NSS/UTMP static warnings on minimal initramfs.
text = set_opt(text, "CONFIG_FEATURE_UTMP", None)
text = set_opt(text, "CONFIG_FEATURE_WTMP", None)
cfg.write_text(text, encoding="utf-8")
PY
fi
make -C "$BUSYBOX_BUILD" ARCH=arm CROSS_COMPILE="$CROSS_PREFIX" oldconfig </dev/null >/dev/null
make -C "$BUSYBOX_BUILD" ARCH=arm CROSS_COMPILE="$CROSS_PREFIX" -j"$(nproc)" busybox
cp "$BUSYBOX_BUILD/.config" "$OUT_DIR/src/busybox.config"
cp "$BUSYBOX_BUILD/busybox" "$OUT_DIR/bin/busybox"
"$STRIP" "$OUT_DIR/bin/busybox" 2>/dev/null || true

echo "== [3/4] Building standalone open-source static ARM adbd (Apache-2.0, zero OpenSSL) =="
if [[ -n "${ADBD_SOURCE_DIR:-}" ]]; then
    echo "ERROR: ADBD_SOURCE_DIR override is disallowed; build from pinned upstream commit or verified third-party-sources bundle." >&2
    exit 1
fi
ADBD_SRC="$OUT_DIR/adbd-src"
rm -rf "$ADBD_SRC"
if [[ -f "$REPO_ROOT/adbd/UPSTREAM_COMMIT.txt" && -f "$REPO_ROOT/MANIFEST.json" ]]; then
    # Rebuilding offline from an extracted echo-mt8167-third-party-sources.tar.gz bundle:
    # verify pinned commit and exact source-tree digest recorded in MANIFEST.json.
    python3 - "$REPO_ROOT/adbd" "$REPO_ROOT/MANIFEST.json" "$ADBD_COMMIT" <<'PY'
import hashlib, json, sys
from pathlib import Path

adbd_dir = Path(sys.argv[1])
manifest = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
expected_commit = sys.argv[3]
recorded_commit = (adbd_dir / "UPSTREAM_COMMIT.txt").read_text(encoding="utf-8").strip()
if recorded_commit != expected_commit or manifest.get("adbd_upstream_commit") != expected_commit:
    raise SystemExit(f"ERROR: bundled adbd commit mismatch ({recorded_commit!r} vs {expected_commit!r})")
expected_tree = manifest.get("adbd_source_tree_sha256")
if not expected_tree:
    raise SystemExit("ERROR: MANIFEST.json missing adbd_source_tree_sha256")
h = hashlib.sha256()
for path in sorted(p for p in adbd_dir.rglob("*") if p.is_file()):
    rel = path.relative_to(adbd_dir).as_posix().encode("utf-8")
    h.update(rel + b"\0" + path.read_bytes() + b"\0")
if h.hexdigest() != expected_tree:
    raise SystemExit(f"ERROR: bundled adbd source tree digest mismatch ({h.hexdigest()} != {expected_tree})")
PY
    cp -R "$REPO_ROOT/adbd" "$ADBD_SRC"
else
    git clone --no-checkout "$ADBD_REPO_URL" "$ADBD_SRC"
    git -C "$ADBD_SRC" checkout --detach "$ADBD_COMMIT"
    ACTUAL_ADBD_REV="$(git -C "$ADBD_SRC" rev-parse HEAD)"
    if [[ "$ACTUAL_ADBD_REV" != "$ADBD_COMMIT" ]]; then
        echo "ERROR: adbd HEAD ($ACTUAL_ADBD_REV) does not match pinned commit ($ADBD_COMMIT)" >&2
        exit 1
    fi
    if [[ -n "$(git -C "$ADBD_SRC" status --porcelain)" ]]; then
        echo "ERROR: adbd checkout is dirty before applying patches" >&2
        exit 1
    fi
fi

# Guard legacy gettid() for glibc >= 2.30, replace <sys/capability.h> with
# <linux/capability.h>, and add prominent Apache-2.0 Section 4(b) modification
# notices to every changed upstream file.
python3 - "$ADBD_SRC" <<'PY'
from pathlib import Path
import sys

root = Path(sys.argv[1])

def add_notice(txt: str, notice: str) -> str:
    if notice in txt:
        return txt
    return notice + "\n" + txt

th = root / "include/cutils/threads.h"
txt = th.read_text(encoding="utf-8")
if "GLIBC_MINOR" not in txt:
    txt = txt.replace(
        "extern pid_t gettid();",
        "#if !defined(__GLIBC__) || (__GLIBC__ == 2 && __GLIBC_MINOR__ < 30)\nextern pid_t gettid();\n#endif",
    )
txt = add_notice(
    txt,
    "/* Modified by echo-mt8167-installer (Apache-2.0 Section 4(b)): guarded legacy gettid() declaration for glibc >= 2.30. */",
)
th.write_text(txt, encoding="utf-8")

tc = root / "libcutils/threads.c"
txt = tc.read_text(encoding="utf-8")
if "GLIBC_MINOR" not in txt:
    txt = txt.replace(
        "#ifndef __ANDROID__",
        "#if !defined(__ANDROID__) && (!defined(__GLIBC__) || (__GLIBC__ == 2 && __GLIBC_MINOR__ < 30))",
    )
txt = add_notice(
    txt,
    "/* Modified by echo-mt8167-installer (Apache-2.0 Section 4(b)): guarded legacy gettid() definition for glibc >= 2.30. */",
)
tc.write_text(txt, encoding="utf-8")

ac = root / "adb/adb.cpp"
txt = ac.read_text(encoding="utf-8")
if "<sys/capability.h>" in txt:
    txt = txt.replace("#include <sys/capability.h>", "#include <linux/capability.h>")
txt = add_notice(
    txt,
    "/* Modified by echo-mt8167-installer (Apache-2.0 Section 4(b)): replaced <sys/capability.h> include with <linux/capability.h>. */",
)
ac.write_text(txt, encoding="utf-8")
PY

cat > "$OUT_DIR/obj/adb_auth_noauth.cpp" <<'EOF'
/* Added by echo-mt8167-installer: minimal no-auth stub for USB-only RAM recovery. */
#include "sysdeps.h"
#include "adb_auth.h"

void adbd_auth_init(void) {}
void adbd_cloexec_auth_socket() {}
int adb_auth_generate_token(void*, size_t) { return 0; }
int adb_auth_verify(uint8_t*, size_t, uint8_t*, int) { return 1; }
void adb_auth_confirm_key(unsigned char*, size_t, atransport* t) { adb_auth_verified(t); }
EOF

ADBD_REV="$ADBD_COMMIT"
ADBD_SHORT="${ADBD_REV:0:12}-mini"

COMMON_FLAGS=(
    -O2
    -DADB_HOST=0
    -DADB_NON_ANDROID=1
    -DALLOW_ADBD_ROOT=1
    -DALLOW_ADBD_NO_AUTH=1
    -DANDROID_SMP=1
    -DHAVE_PTHREADS=1
    -D_GNU_SOURCE
    -D_FILE_OFFSET_BITS=64
    -DPROP_NAME_MAX=32
    -DPROP_VALUE_MAX=92
    "-DADB_REVISION=\"$ADBD_SHORT\""
    -Wno-unused-parameter
    -Wno-unused-function
    -Wno-deprecated-declarations
    -I"$ADBD_SRC/include"
    -I"$ADBD_SRC/base/include"
    -I"$ADBD_SRC/adb"
    -I"$ADBD_SRC/libcutils"
)

C_SRCS=(
    "$ADBD_SRC/libcutils/hashmap.c"
    "$ADBD_SRC/libcutils/native_handle.c"
    "$ADBD_SRC/libcutils/socket_inaddr_any_server_unix.c"
    "$ADBD_SRC/libcutils/socket_local_client_unix.c"
    "$ADBD_SRC/libcutils/socket_local_server_unix.c"
    "$ADBD_SRC/libcutils/socket_loopback_client_unix.c"
    "$ADBD_SRC/libcutils/socket_loopback_server_unix.c"
    "$ADBD_SRC/libcutils/socket_network_client_unix.c"
    "$ADBD_SRC/libcutils/config_utils.c"
    "$ADBD_SRC/libcutils/load_file.c"
    "$ADBD_SRC/libcutils/open_memstream.c"
    "$ADBD_SRC/libcutils/strdup16to8.c"
    "$ADBD_SRC/libcutils/strdup8to16.c"
    "$ADBD_SRC/libcutils/record_stream.c"
    "$ADBD_SRC/libcutils/process_name.c"
    "$ADBD_SRC/libcutils/properties_nonandroid.c"
    "$ADBD_SRC/libcutils/threads.c"
    "$ADBD_SRC/libcutils/sched_policy.c"
    "$ADBD_SRC/libcutils/iosched_policy.c"
)

CXX_SRCS=(
    "$ADBD_SRC/libcutils/sockets.cpp"
    "$ADBD_SRC/libcutils/sockets_unix.cpp"
    "$ADBD_SRC/base/errors_unix.cpp"
    "$ADBD_SRC/base/file.cpp"
    "$ADBD_SRC/base/logging.cpp"
    "$ADBD_SRC/base/parsenetaddress.cpp"
    "$ADBD_SRC/base/stringprintf.cpp"
    "$ADBD_SRC/base/strings.cpp"
    "$ADBD_SRC/adb/adb.cpp"
    "$ADBD_SRC/adb/adb_auth.cpp"
    "$ADBD_SRC/adb/adb_utils.cpp"
    "$ADBD_SRC/adb/adb_trace.cpp"
    "$ADBD_SRC/adb/adb_io.cpp"
    "$ADBD_SRC/adb/adb_listeners.cpp"
    "$ADBD_SRC/adb/diagnose_usb.cpp"
    "$ADBD_SRC/adb/shell_service.cpp"
    "$ADBD_SRC/adb/shell_service_protocol.cpp"
    "$ADBD_SRC/adb/sockets.cpp"
    "$ADBD_SRC/adb/transport.cpp"
    "$ADBD_SRC/adb/transport_local.cpp"
    "$ADBD_SRC/adb/transport_usb.cpp"
    "$ADBD_SRC/adb/log-non-android.cpp"
    "$ADBD_SRC/adb/fdevent.cpp"
    "$ADBD_SRC/adb/get_my_path_linux.cpp"
    "$ADBD_SRC/adb/services.cpp"
    "$ADBD_SRC/adb/file_sync_service.cpp"
    "$ADBD_SRC/adb/framebuffer_service.cpp"
    "$ADBD_SRC/adb/remount_service.cpp"
    "$ADBD_SRC/adb/set_verity_enable_state_service.cpp"
    "$ADBD_SRC/adb/usb_linux_client.cpp"
    "$ADBD_SRC/adb/daemon/main.cpp"
    "$OUT_DIR/obj/adb_auth_noauth.cpp"
)

OBJS=()
for src in "${C_SRCS[@]}"; do
    obj="$OUT_DIR/obj/$(basename "$src").o"
    "$CC" "${COMMON_FLAGS[@]}" -c "$src" -o "$obj"
    OBJS+=("$obj")
done
for src in "${CXX_SRCS[@]}"; do
    obj="$OUT_DIR/obj/$(basename "$src" .cpp)_$(basename "$(dirname "$src")").o"
    "$CXX" -std=c++14 "${COMMON_FLAGS[@]}" -c "$src" -o "$obj"
    OBJS+=("$obj")
done

"$CXX" -static "${OBJS[@]}" -pthread -lresolv -lutil -o "$OUT_DIR/bin/adbd"
"$STRIP" "$OUT_DIR/bin/adbd" 2>/dev/null || true
chmod 0755 "$OUT_DIR"/bin/*

echo "== [4/4] Packing deterministic mini-Linux initramfs + self-contained third-party source bundle =="
python3 "$REPO_ROOT/recovery/build_initramfs.py" \
    --bin-dir "$OUT_DIR/bin" \
    --busybox "$OUT_DIR/bin/busybox" \
    --output "$OUT_DIR/crumpet-initramfs.cpio.gz" \
    --manifest "$OUT_DIR/initramfs-manifest.json"

SRC_STAGE="$OUT_DIR/third-party-sources"
rm -rf "$SRC_STAGE"
mkdir -p "$SRC_STAGE/busybox" "$SRC_STAGE/adbd" "$SRC_STAGE/recovery"
cp "$BUSYBOX_TARBALL" "$SRC_STAGE/busybox/$BUSYBOX_TARBALL_NAME"
cp "$OUT_DIR/src/busybox.config" "$SRC_STAGE/busybox/busybox.config"
tar -C "$ADBD_SRC" --exclude=.git -cf - . | tar -C "$SRC_STAGE/adbd" -xf -
printf '%s\n' "$ADBD_REV" > "$SRC_STAGE/adbd/UPSTREAM_COMMIT.txt"
cp "$OUT_DIR/obj/adb_auth_noauth.cpp" "$SRC_STAGE/adbd/adb_auth_noauth.cpp"
cp "$REPO_ROOT/recovery/build_binaries.sh" "$SRC_STAGE/recovery/build_binaries.sh"
cp "$REPO_ROOT/recovery/build_initramfs.py" "$SRC_STAGE/recovery/build_initramfs.py"
cp -R "$REPO_ROOT/recovery/nand" "$SRC_STAGE/recovery/nand"
cp -R "$REPO_ROOT/recovery/initramfs" "$SRC_STAGE/recovery/initramfs"
cp "$REPO_ROOT/NOTICE" "$SRC_STAGE/NOTICE"
cp -R "$REPO_ROOT/licenses" "$SRC_STAGE/licenses"

{
    echo "CC: $("$CC" --version | head -n 1)"
    echo "CXX: $("$CXX" --version | head -n 1)"
    if command -v dpkg-query >/dev/null 2>&1; then
        dpkg-query -W -f='${Package} ${Version} (Source: ${Source})\n' \
            libc6-dev-armhf-cross gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf 2>/dev/null || true
    fi
} > "$SRC_STAGE/TOOLCHAIN.txt"

python3 - "$SRC_STAGE/MANIFEST.json" "$OUT_DIR" "$BUSYBOX_TARBALL" "$ADBD_REV" "$SRC_STAGE/adbd" <<'PY'
import hashlib, json, sys
from pathlib import Path

manifest_out = Path(sys.argv[1])
out_dir = Path(sys.argv[2])
bb_tar = Path(sys.argv[3])
adbd_rev = sys.argv[4]
adbd_stage = Path(sys.argv[5])

def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def dir_sha(root: Path) -> str:
    h = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix().encode("utf-8")
        h.update(rel + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()

data = {
    "busybox_version": "1.36.1",
    "busybox_tarball_sha256": sha(bb_tar),
    "busybox_config_sha256": sha(out_dir / "src/busybox.config"),
    "busybox_binary_sha256": sha(out_dir / "bin/busybox"),
    "adbd_upstream_commit": adbd_rev,
    "adbd_source_tree_sha256": dir_sha(adbd_stage),
    "adbd_binary_sha256": sha(out_dir / "bin/adbd"),
    "initramfs_sha256": sha(out_dir / "crumpet-initramfs.cpio.gz"),
}
manifest_out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY

tar -C "$OUT_DIR" -czf "$OUT_DIR/echo-mt8167-third-party-sources.tar.gz" third-party-sources
(cd "$OUT_DIR" && sha256sum echo-mt8167-third-party-sources.tar.gz > echo-mt8167-third-party-sources.tar.gz.sha256)

echo "Built mini-Linux initramfs: $OUT_DIR/crumpet-initramfs.cpio.gz"
echo "Built third-party sources:  $OUT_DIR/echo-mt8167-third-party-sources.tar.gz"
