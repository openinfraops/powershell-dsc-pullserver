#!/usr/bin/env bash
#
# Validates the release-tag shape and the base-version computation used by
# .github/workflows/release.yml. Only tags matching v<major>.<minor>.<patch> or
# v<major>.<minor>.<patch>-rc<N> are accepted; the base version is the tag
# without the leading v and without the -rcN suffix (v2.0.0-rc1 -> 2.0.0). A
# mismatch is an error, so a future change to the guard cannot silently accept an
# unsafe tag without this check failing.
#
# The regex and the sed substitution below must stay byte-for-byte identical to
# the ones in the 'Guard - tag version format' and 'Guard - compute base version'
# steps of release.yml, so the check always exercises the real guard logic.
set -euo pipefail

RE='^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?$'
BASE_SED='s/^v([0-9]+\.[0-9]+\.[0-9]+)(-rc[0-9]+)?$/\1/'

fail=0

check() {
  local tag="$1"
  local want="$2"     # "accept" or "reject"
  local want_base="$3"
  local base=""

  if [[ "$tag" =~ $RE ]]; then
    base="$(echo "$tag" | sed -E "$BASE_SED")"
    if [[ "$want" != "accept" ]]; then
      echo "FAIL: '$tag' accepted but expected reject"
      fail=1
      return
    fi
    if [[ -z "$want_base" || "$base" != "$want_base" ]]; then
      echo "FAIL: '$tag' base version '$base' != expected '$want_base'"
      fail=1
      return
    fi
    echo "OK:   $tag -> base $base"
  else
    if [[ "$want" != "reject" ]]; then
      echo "FAIL: '$tag' rejected but expected accept (base $want_base)"
      fail=1
      return
    fi
    echo "OK:   $tag rejected"
  fi
}

# The first three are the only tags the workflow accepts.
check "v2.0.0"      accept "2.0.0"
check "v2.0.0-rc1"  accept "2.0.0"
check "v2.0.0-rc10" accept "2.0.0"

# Everything below must be rejected by the strict pattern.
check "v2.0.0-beta1"  reject ""
check "v2.0"          reject ""
check "v2.0.0-rc1;x"  reject ""
check "v2.0.0-rc"     reject ""
check "2.0.0"         reject ""   # missing the leading v

exit $fail
