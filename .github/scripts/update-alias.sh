#!/usr/bin/env bash

# Copyright 2027 Deep BI, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Point one floating tag at a specific published Druid version, including an older one.
# Usage: update-alias.sh preview | apply
# Both modes read SOURCE_TAG, TARGET_ALIAS and GH_TOKEN. Apply also needs the preview's
# EXPECTED_PLAN and the AUTHFILE written by registry-login.sh.

set -euo pipefail

scripts="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "${scripts}/lib.sh"

mode="${1:-}"
[[ "${mode}" == preview || "${mode}" == apply ]] || fail "Expected preview or apply"
version="${SOURCE_TAG#v}"
is_release_version "${version}" || fail "Expected a release version such as 38.0.0-deepbi4 or 31.0.2-patch10"
line_alias="$(version_line "${version}")-latest"
if [[ "${TARGET_ALIAS}" != latest && "${TARGET_ALIAS}" != "${line_alias}" ]]; then
  fail "For ${version} the target must be latest or ${line_alias}"
fi

export IMAGE_REPOSITORY=deepbi/druid
export WORK_DIR="${WORK_DIR:-${RUNNER_TEMP:?RUNNER_TEMP is not set}/docker-image}"
summary="${GITHUB_STEP_SUMMARY:-/dev/stdout}"

# A preview must pass the same checks as a write. The build workflow's dry run allows drafts.
# Keep the resolver's update_latest log consistent with the one alias requested.
update_latest=false
if [[ "${TARGET_ALIAS}" == latest ]]; then
  update_latest=true
fi
RELEASE_TAG="v${version}" DRY_RUN=false UPDATE_LATEST="${update_latest}" bash "${scripts}/resolve-release.sh"
release="${WORK_DIR}/release.json"
jq -e '.draft == false and .prerelease == false' "${release}" > /dev/null \
  || fail "Only a published stable release can be an alias target"
digest="$(jq -r '.existing_digest // empty' "${release}")"
[[ -n "${digest}" ]] || fail "No Docker Hub image for ${IMAGE_REPOSITORY}:${version}"
previous="$(registry_digest docker.io "${IMAGE_REPOSITORY}" "${TARGET_ALIAS}")"
[[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "Invalid source digest"
[[ -z "${previous}" || "${previous}" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "Invalid alias digest"

# The preview and apply jobs use different runners. Compare the release identity and both
# digests again after waiting for approval and for any concurrent publisher.
plan="$(jq -c --arg target "${TARGET_ALIAS}" --arg previous "${previous}" \
  '{release_id, tag, commit, existing_digest, target: $target, previous: $previous}' "${release}")"
if [[ "${mode}" == apply && "${plan}" != "${EXPECTED_PLAN:-}" ]]; then
  fail "The release, source image or alias changed after preview. Start a new run."
fi

{
  printf '## `%s:%s` to `%s`\n\n' "${IMAGE_REPOSITORY}" "${TARGET_ALIAS}" "${version}"
  printf '| Current digest | Requested digest |\n| --- | --- |\n'
  printf '| `%s` | `%s` |\n\n' "${previous:-missing}" "${digest}"
} >> "${summary}"

if [[ "${previous}" == "${digest}" ]]; then
  echo "Already up to date. No write needed." >> "${summary}"
  set_output changed false
  exit 0
fi
if [[ "${mode}" == preview ]]; then
  set_output plan "${plan}"
  set_output changed true
  echo "Preview only. This job made no changes." >> "${summary}"
  exit 0
fi

bash "${scripts}/recheck-release.sh"
require_release_check "${WORK_DIR}"
jq -e '.prerelease == false' "${WORK_DIR}/release-check.json" > /dev/null \
  || fail "The release became a pre-release after preview"

# Preserve the complete index and all platforms. Never write a version tag.
image="docker://docker.io/${IMAGE_REPOSITORY}"
skopeo copy --retry-times 3 --multi-arch all --preserve-digests --authfile "${AUTHFILE:?AUTHFILE is not set}" \
  "${image}@${digest}" "${image}:${TARGET_ALIAS}"
after="$(registry_digest docker.io "${IMAGE_REPOSITORY}" "${TARGET_ALIAS}")"
if [[ "${after}" != "${digest}" ]]; then
  fail "Verification failed for ${TARGET_ALIAS}. Expected ${digest}, got ${after:-missing}"
fi
printf 'Updated and verified `%s:%s` at `%s`.\n' "${IMAGE_REPOSITORY}" "${TARGET_ALIAS}" "${after}" >> "${summary}"
