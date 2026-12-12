# Pinned by digest, which also pins the nightly Rust and cargo-fuzz it ships
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:7b4e08f06ddb4aa715002abe8c24253d6304b52536ac027cd245134fafb44d37
COPY . $SRC/gpg-import
WORKDIR $SRC/gpg-import
COPY .clusterfuzzlite/build.sh $SRC/
