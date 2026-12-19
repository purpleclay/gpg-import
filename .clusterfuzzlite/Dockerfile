# Pinned by digest, which also pins the nightly Rust and cargo-fuzz it ships
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:3ed8bf79986e2c6b008d871c387303c9f9a01d21f92a559dc5e4ce17ea5a2ef8
COPY . $SRC/gpg-import
WORKDIR $SRC/gpg-import
COPY .clusterfuzzlite/build.sh $SRC/
