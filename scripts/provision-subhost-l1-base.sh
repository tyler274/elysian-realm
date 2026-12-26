#!/usr/bin/env bash
# Fail-closed base image provisioner for L1 nested-SVM ElyOS sub-hosts
# (DAB-1531, M28.7).
#
# Installs a built l1-root.raw disk image onto the dedicated `agents` ZFS pool
# (default: agents/elysian/vms/base@golden/l1-root.raw) with strict findmnt and
# path guards blocking rpool, /tmp, /var/tmp, and traversal paths.
set -euo pipefail

DATASET="agents/elysian/vms/base"
SNAPSHOT="golden"
MOUNT_PATH="/agents/elysian/vms/base"
IMAGE_NAME="l1-root.raw"
SOURCE_IMAGE=""
DRY_RUN=0
FINDMNT_BIN="findmnt"
ZFS_BIN="zfs"

usage() {
  cat <<'EOF'
Usage: provision-subhost-l1-base.sh --source-image <path> [options]

Options:
  --source-image PATH   Path to built l1-root.raw image (required)
  --dataset DATASET     Target ZFS dataset (default: agents/elysian/vms/base)
  --snapshot NAME       Golden snapshot name (default: golden)
  --mount-path PATH     Mounted path of dataset (default: /agents/elysian/vms/base)
  --dry-run             Validate all guards and print plan without writing
  --findmnt-bin PATH    Override findmnt binary (for offline tests)
  --zfs-bin PATH        Override zfs binary (for offline tests)
  -h, --help            Show this help message
EOF
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

validate_safe_text() {
  local label="$1"
  local value="$2"
  [[ -n "$value" ]] || die "$label must not be empty"
  if [[ "$value" == *$'\n'* || "$value" == *$'\r'* || "$value" == *$'\t'* ]]; then
    die "$label must not contain control whitespace"
  fi
  if [[ "$value" =~ [[:cntrl:]] ]]; then
    die "$label must not contain control characters"
  fi
  if [[ "$value" == *\\* ]]; then
    die "$label must not contain backslashes"
  fi
}

validate_dataset() {
  local ds="$1"
  validate_safe_text "dataset" "$ds"
  [[ "$ds" != rpool && "$ds" != rpool/* ]] || die "refusing rpool dataset: $ds"
  [[ "$ds" == agents/elysian/vms/* ]] || die "dataset must be strictly under agents/elysian/vms/: $ds"
  [[ "$ds" != */ ]] || die "dataset must not have a trailing slash: $ds"
  [[ "$ds" != *//* ]] || die "dataset must not contain empty path segments: $ds"
  [[ "$ds" != *"@"* && "$ds" != *"#"* ]] || die "dataset must not include snapshot/bookmark suffix: $ds"
  if [[ "$ds" =~ ^[A-Za-z0-9._/-]+$ ]]; then
    :
  else
    die "dataset contains disallowed characters: $ds"
  fi
  IFS='/' read -r -a parts <<< "$ds"
  for part in "${parts[@]}"; do
    [[ "$part" != "." && "$part" != ".." && -n "$part" ]] || die "dataset contains invalid segment '$part': $ds"
  done
}

validate_snapshot() {
  local snap="$1"
  validate_safe_text "snapshot" "$snap"
  [[ "$snap" =~ ^[A-Za-z0-9._-]+$ ]] || die "snapshot name contains disallowed characters: $snap"
  [[ "$snap" != "." && "$snap" != ".." ]] || die "snapshot name invalid: $snap"
}

validate_mount_path() {
  local mp="$1"
  validate_safe_text "mount-path" "$mp"
  [[ "$mp" == /* ]] || die "mount-path must be absolute: $mp"
  [[ "$mp" != /tmp && "$mp" != /tmp/* ]] || die "refusing /tmp mount-path: $mp"
  [[ "$mp" != /var/tmp && "$mp" != /var/tmp/* ]] || die "refusing /var/tmp mount-path: $mp"
  [[ "$mp" != /rpool && "$mp" != /rpool/* ]] || die "refusing /rpool mount-path: $mp"
  [[ "$mp" == /agents/elysian/vms/* ]] || die "mount-path must be strictly under /agents/elysian/vms/: $mp"
  [[ "$mp" != */ ]] || die "mount-path must not have a trailing slash: $mp"
  [[ "$mp" != *//* ]] || die "mount-path must not contain empty path segments: $mp"
  if [[ "$mp" =~ ^/[A-Za-z0-9._/-]+$ ]]; then
    :
  else
    die "mount-path contains disallowed characters: $mp"
  fi
  IFS='/' read -r -a parts <<< "${mp#/}"
  for part in "${parts[@]}"; do
    [[ "$part" != "." && "$part" != ".." && "$part" != ".zfs" && -n "$part" ]] || die "mount-path contains invalid segment '$part': $mp"
  done
}

validate_source_image() {
  local src="$1"
  validate_safe_text "source-image" "$src"
  [[ "$src" != *"/../"* && "$src" != ../* && "$src" != */.. && "$src" != ".." ]] || die "source-image must not contain traversal segments: $src"
  [[ "$src" != /tmp/* && "$src" != /var/tmp/* ]] || die "refusing /tmp source-image: $src"
  [[ -f "$src" ]] || die "source-image does not exist or is not a regular file: $src"
  local resolved=""
  resolved="$(realpath -e -- "$src")" || die "failed to resolve realpath of source-image: $src"
  [[ "$resolved" != /tmp && "$resolved" != /tmp/* && "$resolved" != /var/tmp && "$resolved" != /var/tmp/* ]] || die "refusing /tmp resolved source-image: $resolved"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source-image)
      [[ $# -ge 2 ]] || die "--source-image requires a value"
      SOURCE_IMAGE="$2"
      shift 2
      ;;
    --dataset)
      [[ $# -ge 2 ]] || die "--dataset requires a value"
      DATASET="$2"
      shift 2
      ;;
    --snapshot)
      [[ $# -ge 2 ]] || die "--snapshot requires a value"
      SNAPSHOT="$2"
      shift 2
      ;;
    --mount-path)
      [[ $# -ge 2 ]] || die "--mount-path requires a value"
      MOUNT_PATH="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --findmnt-bin)
      [[ $# -ge 2 ]] || die "--findmnt-bin requires a value"
      FINDMNT_BIN="$2"
      shift 2
      ;;
    --zfs-bin)
      [[ $# -ge 2 ]] || die "--zfs-bin requires a value"
      ZFS_BIN="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1"
      ;;
  esac
done

validate_dataset "$DATASET"
validate_snapshot "$SNAPSHOT"
validate_mount_path "$MOUNT_PATH"
validate_source_image "$SOURCE_IMAGE"

# Fail-closed mount verification via findmnt.
mounted_source=""
if ! mounted_source="$("$FINDMNT_BIN" --noheadings --output SOURCE "$MOUNT_PATH" 2>/dev/null)"; then
  die "mount-path is not mounted (findmnt failed): $MOUNT_PATH"
fi
mounted_source="${mounted_source%%$'\n'*}"
mounted_source="${mounted_source//[[:space:]]/}"
[[ -n "$mounted_source" ]] || die "findmnt returned empty source for $MOUNT_PATH"
[[ "$mounted_source" != rpool && "$mounted_source" != rpool/* ]] || die "refusing rpool mount source '$mounted_source' at $MOUNT_PATH"
[[ "$mounted_source" == agents/elysian/vms/* ]] || die "mount source '$mounted_source' must be under agents/elysian/vms/"

DEST_PATH="${MOUNT_PATH}/${IMAGE_NAME}"
SNAP_REF="${DATASET}@${SNAPSHOT}"
PLAN_REF="${SNAP_REF}/${IMAGE_NAME}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "DRY_RUN_OK"
  echo "SOURCE_IMAGE=${SOURCE_IMAGE}"
  echo "TARGET_DATASET=${DATASET}"
  echo "MOUNT_SOURCE=${mounted_source}"
  echo "SNAPSHOT_REF=${SNAP_REF}"
  echo "DEST_PATH=${DEST_PATH}"
  echo "GOLDEN_REF=${PLAN_REF}"
  exit 0
fi

# Refuse to overwrite an existing golden snapshot.
if "$ZFS_BIN" list -H -t snapshot "$SNAP_REF" >/dev/null 2>&1; then
  die "golden snapshot already exists (refusing overwrite): $SNAP_REF"
fi

TMP_DEST="${DEST_PATH}.tmp.$$"
trap 'rm -f "$TMP_DEST"' EXIT
cp --reflink=auto "$SOURCE_IMAGE" "$TMP_DEST"
src_sha="$(sha256sum "$SOURCE_IMAGE" | awk '{print $1}')"
dst_sha="$(sha256sum "$TMP_DEST" | awk '{print $1}')"
[[ "$src_sha" == "$dst_sha" ]] || die "SHA-256 mismatch after copy ($src_sha != $dst_sha)"
mv -f "$TMP_DEST" "$DEST_PATH"
"$ZFS_BIN" snapshot "$SNAP_REF"
echo "PROVISION_OK GOLDEN_REF=${PLAN_REF} SHA256=${dst_sha}"
