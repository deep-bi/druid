#!/usr/bin/env bash

# Copyright 2026 Deep BI, Inc.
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
#--------------------------------------------------------------------

# Loads one platform of the image the build job built and tested, on a runner of that platform, for the
# smoke test there. The archive must hold the image index of build.json. Only that platform's image goes
# from the archive to the run's throwaway local registry, under the candidate name build-image.sh gave it,
# and the engine pulls it back by digest, so the smoke test runs the image that gets published.
#
# Environment:
#   WORK_DIR  working directory with release.json, build.json and image.oci.tar of the build job
#   PLATFORM  platform to load, one of IMAGE_PLATFORMS, for example linux/arm64

set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

WORK_DIR="${WORK_DIR:-${RUNNER_TEMP:?RUNNER_TEMP is not set}/docker-image}"
PLATFORM="${PLATFORM:?PLATFORM is not set}"
platform_arch "${PLATFORM}" > /dev/null

version="$(jq -r '.version' "${WORK_DIR}/release.json")"
archive="${WORK_DIR}/image.oci.tar"
built="$(jq -c --arg platform "${PLATFORM}" '.platforms[] | select(.platform == $platform)' "${WORK_DIR}/build.json")"
if [[ -z "${built}" ]]; then
  fail "build.json has no ${PLATFORM} image"
fi
candidate="$(jq -r '.candidate' <<< "${built}")"
manifest_digest="$(jq -r '.manifest_digest' <<< "${built}")"
if [[ "${candidate}" != "${LOCAL_REGISTRY}/"*"@${manifest_digest}" ]]; then
  fail "The ${PLATFORM} candidate ${candidate} is not ${manifest_digest} in ${LOCAL_REGISTRY}"
fi
repository="${candidate#"${LOCAL_REGISTRY}/"}"
repository="${repository%@*}"

# The index digest covers the digests of the platform images.
archived="$(jq -r '.index_digest' <<< "$(oci_archive_images "${archive}")")"
if [[ "${archived}" != "$(jq -r '.index_digest' "${WORK_DIR}/build.json")" ]]; then
  fail "$(basename "${archive}") holds the image index ${archived}, not the one of build.json"
fi

start_local_registry
skopeo --override-os "${PLATFORM%%/*}" --override-arch "${PLATFORM#*/}" copy --retry-times 3 \
  --multi-arch system --preserve-digests --dest-tls-verify=false \
  "oci-archive:${archive}" "docker://${LOCAL_REGISTRY}/${repository}:${version}"
pushed="$(registry_digest "${LOCAL_REGISTRY}" "${repository}" "${version}")"
if [[ "${pushed}" != "${manifest_digest}" ]]; then
  fail "The local registry reports ${pushed:-nothing} for the ${PLATFORM} candidate, but build.json says ${manifest_digest}"
fi
pull_image "${candidate}" "${PLATFORM}" "$(jq -r '.config_digest' <<< "${built}")"
log "Loaded the ${PLATFORM} image ${candidate}"
