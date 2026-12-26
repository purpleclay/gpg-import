# Pinned by digest, which also pins the nightly Rust and cargo-fuzz it ships
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:8a0bf96cbd755ae274d9841aa27c7d2f6fa18e5362e50c9cf304e9d6bc0ca92c
COPY . $SRC/gpg-import
WORKDIR $SRC/gpg-import
COPY .clusterfuzzlite/build.sh $SRC/
