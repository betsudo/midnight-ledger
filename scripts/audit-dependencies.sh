#!/usr/bin/env bash

# This file is part of midnight-ledger.
# Copyright (C) Midnight Foundation
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
# http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail

report=$(mktemp)
trap 'rm -f "$report"' EXIT

if cargo audit --json "$@" > "$report"; then
    cat "$report"
    exit 0
fi
cat "$report"

# RustSec recommends the serial backend for Dalek 4.1.3. Apply the
# exception only to this crates.io version in the maintained build.
# https://rustsec.org/advisories/RUSTSEC-2026-0620.html
if ! jq -e '
    [.vulnerabilities.list[].advisory.id] == ["RUSTSEC-2026-0620"]
    and .vulnerabilities.list[0].package.name == "curve25519-dalek"
    and .vulnerabilities.list[0].package.version == "4.1.3"
    and .vulnerabilities.list[0].package.source == "registry+https://github.com/rust-lang/crates.io-index"
' "$report" >/dev/null; then
    exit 1
fi

if ! rustc -vV | grep -E '^release: [0-9]+\.[0-9]+\.[0-9]+$' >/dev/null; then
    echo "Dalek audit mitigation requires the stable Rust toolchain." >&2
    exit 1
fi

if ! grep -Fxq "rustflags = [\"--cfg\", 'curve25519_dalek_backend=\"serial\"']" .cargo/config.toml; then
    echo "Dalek audit mitigation requires the workspace serial backend." >&2
    exit 1
fi

echo "Auditing with the RUSTSEC-2026-0620 exception for mitigated Dalek 4.1.3." >&2
cargo audit --ignore RUSTSEC-2026-0620 "$@"
