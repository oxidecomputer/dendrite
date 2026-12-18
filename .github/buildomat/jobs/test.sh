#!/bin/bash
#:
#: name = "test"
#: variety = "basic"
#: target = "helios-3.0"
#: rust_toolchain = true
#: access_repos = [
#:   "oxidecomputer/p4",
#: ]
#:

set -o errexit
set -o pipefail
set -o xtrace

source .github/buildomat/common.sh
source .github/buildomat/illumos.sh

banner "copyrights"
./tools/check_copyrights.sh || exit 1

banner "clippy"
for feat in tofino_stub tofino_asic softnpu
do
	cargo clippy --features $feat -- --deny warnings
done

banner "fmt"
cargo fmt -- --check

banner "codegen"
PATH=/opt/gcc-14/bin:$PATH cargo xtask codegen --stages "$TOFINO_STAGES"
export P4_DIR=`pwd`/target/proto/opt/oxide/dendrite/sidecar

banner "test"
for feat in tofino_stub tofino_asic softnpu
do
    RUST_BACKTRACE=full cargo test --features $feat --no-fail-fast
done
