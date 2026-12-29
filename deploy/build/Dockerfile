FROM rust:1.101.0-trixie@sha256:5acc77a1b13f4770295cabb9bec92ad15fea1f773af2e468a26af954b2fb31be
RUN rustup component add clippy
# Freeze package resolution for build and verification prerequisites.
RUN rm -f /etc/apt/sources.list.d/debian.sources && printf '%s\n' 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20261020T000000Z trixie main' > /etc/apt/sources.list && apt-get update && apt-get install -y --no-install-recommends python3 clang lld cmake pkg-config openjdk-21-jdk-headless && rm -rf /var/lib/apt/lists/*
# Hermit's kernel build clears CARGO_HOME and RUSTUP_HOME. Its default paths must
# resolve to the same persistent caches used by preparation and offline rebuilds.
RUN ln -s /usr/local/cargo /root/.cargo && ln -s /usr/local/rustup /root/.rustup && env -u CARGO_HOME -u RUSTUP_HOME -u RUSTUP_TOOLCHAIN rustup run "$RUST_VERSION" cargo --version
