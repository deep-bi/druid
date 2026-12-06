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

# Builds distribution/docker/Dockerfile of the release commit with BUILD_FROM_SOURCE=false, so nothing is
# compiled and the image carries the jars of the release assets. One build writes an image index with an
# image for each of IMAGE_PLATFORMS to a single OCI archive, which is what gets published. The image for
# the other architecture builds and runs under QEMU on this runner. For the smoke test, the archive goes to
# the run's throwaway local registry and the engine pulls each platform back by digest, so the tested
# image is the published image, byte for byte. Only the runner's own platform stays pulled, for the smoke
# test here; load-candidate.sh loads the other one on a runner of that architecture.
#
# Environment:
#   SRC_DIR            checkout of the release commit, prepared by prepare-context.sh
#   WORK_DIR           working directory with release.json
#   GITHUB_REPOSITORY  owner/repo, for the image labels
#   IMAGE_REPOSITORY   Docker Hub repository (default deepbi/druid)
#
# Writes build.json and image.oci.tar to WORK_DIR and sets the step output digest, the digest of the image
# index.

set -euo pipefail

# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

SRC_DIR="${SRC_DIR:?SRC_DIR is not set}"
REPO="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}"
IMAGE_REPOSITORY="${IMAGE_REPOSITORY:-deepbi/druid}"
WORK_DIR="${WORK_DIR:-${RUNNER_TEMP:?RUNNER_TEMP is not set}/docker-image}"

version="$(jq -r '.version' "${WORK_DIR}/release.json")"
commit="$(jq -r '.commit' "${WORK_DIR}/release.json")"
tag="$(jq -r '.tag' "${WORK_DIR}/release.json")"
dockerfile="${SRC_DIR}/distribution/docker/Dockerfile"
archive="${WORK_DIR}/image.oci.tar"
builder=deepbi-docker-image
# A dry run rehearses the publish to deepbi/druid in the same local registry, so the candidate gets a
# repository of its own there.
candidate_repository="candidate/${IMAGE_REPOSITORY##*/}"

# Every FROM in the Dockerfile is a floating tag, so record what each one resolves to right before the
# build. The runtime base is checked against the built image afterwards.
base_list="$(dockerfile_base_images "${dockerfile}")"
bases='[]'
while IFS= read -r image; do
  digest="$(image_digest "${image}")"
  if [[ ! "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    fail "Cannot resolve base image ${image}"
  fi
  bases="$(jq --arg image "${image}" --arg digest "${digest}" '. + [{image: $image, digest: $digest}]' <<< "${bases}")"
  log "Base image ${image}: ${digest}"
done <<< "${base_list}"

if ! docker buildx inspect "${builder}" > /dev/null 2>&1; then
  docker buildx create --name "${builder}" --driver docker-container > /dev/null
fi

docker buildx build \
  --builder "${builder}" \
  --file "${dockerfile}" \
  --platform "$(IFS=,; echo "${IMAGE_PLATFORMS[*]}")" \
  --build-arg BUILD_FROM_SOURCE=false \
  --label "org.opencontainers.image.source=https://github.com/${REPO}" \
  --label "org.opencontainers.image.revision=${commit}" \
  --label "org.opencontainers.image.version=${version}" \
  --label "org.opencontainers.image.url=https://github.com/${REPO}/releases/tag/${tag}" \
  --provenance=false \
  --sbom=false \
  --output "type=oci,dest=${archive},name=docker.io/${IMAGE_REPOSITORY}:${version}" \
  "${SRC_DIR}"

# The builder and its cache are not needed any more, and the smoke test needs the disk space.
docker buildx rm "${builder}" > /dev/null

# The digests come from the archive itself, since that is exactly what gets pushed.
images="$(oci_archive_images "${archive}")"
index_digest="$(jq -r '.index_digest' <<< "${images}")"

# Push the archive to the local registry the same way the publish job pushes it to Docker Hub, then pull
# each platform back by digest.
start_local_registry
skopeo copy --retry-times 3 --multi-arch all --preserve-digests --dest-tls-verify=false \
  "oci-archive:${archive}" "docker://${LOCAL_REGISTRY}/${candidate_repository}:${version}"
pushed="$(registry_digest "${LOCAL_REGISTRY}" "${candidate_repository}" "${version}")"
if [[ "${pushed}" != "${index_digest}" ]]; then
  fail "The local registry reports ${pushed:-nothing} for the candidate, but the archive holds ${index_digest}"
fi

runtime_image="$(jq -r '.[-1].image' <<< "${bases}")"
runtime_digest="$(jq -r '.[-1].digest' <<< "${bases}")"
runtime_configs="$(docker buildx imagetools inspect "${runtime_image}@${runtime_digest}" --format '{{json .Image}}')"
engine="$(engine_platform)"
platforms='[]'
while IFS= read -r built; do
  platform="$(jq -r '.platform' <<< "${built}")"
  manifest_digest="$(jq -r '.manifest_digest' <<< "${built}")"
  candidate="${LOCAL_REGISTRY}/${candidate_repository}@${manifest_digest}"
  pull_image "${candidate}" "${platform}" "$(jq -r '.config_digest' <<< "${built}")"

  base_layers="$(jq -c --arg platform "${platform}" \
    'if has("rootfs") then .rootfs.diff_ids else .[$platform].rootfs.diff_ids end' <<< "${runtime_configs}")"
  if [[ "${base_layers}" == null ]]; then
    fail "${runtime_image}@${runtime_digest} has no ${platform} image"
  fi
  image_layers="$(docker image inspect --format '{{json .RootFS.Layers}}' "${candidate}")"
  if ! jq -e --argjson base "${base_layers}" '.[0:($base | length)] == $base' <<< "${image_layers}" > /dev/null; then
    fail "The ${platform} image is not built on ${runtime_image}@${runtime_digest}. The base image moved during the build; run again."
  fi

  # bash comes from a GitHub download in the Dockerfile, not from a base image, so record its checksum.
  bash_sha256="$(docker run --rm --platform "${platform}" --entrypoint sha256sum "${candidate}" /bin/bash \
    | cut -d' ' -f1)" || fail "Cannot run the ${platform} image on this ${engine} engine. Another architecture needs QEMU."

  platforms="$(jq -c --argjson built "${built}" --arg candidate "${candidate}" --arg bash_sha256 "${bash_sha256}" \
    '. + [$built + {candidate: $candidate, runtime_base_verified: true, bash_static_sha256: $bash_sha256}]' \
    <<< "${platforms}")"
  # This runner smoke-tests only the image of its own platform, so the other one goes to free the disk.
  if [[ "${platform}" != "${engine}" ]]; then
    docker image rm "${candidate}" > /dev/null
  fi
done < <(jq -c '.platforms[]' <<< "${images}")

jq -n --arg index_digest "${index_digest}" --argjson platforms "${platforms}" --argjson base_images "${bases}" '{
    index_digest: $index_digest,
    platforms: $platforms,
    base_images: $base_images
  }' > "${WORK_DIR}/build.json"

set_output digest "${index_digest}"
log "Built ${IMAGE_REPOSITORY}:${version}: index ${index_digest}, $(jq -r \
  'map("\(.platform) \(.manifest_digest), \(.compressed_size) bytes compressed") | join("; ")' <<< "${platforms}")"
