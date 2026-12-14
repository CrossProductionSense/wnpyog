FROM ubuntu:24.04 AS builder

ARG DEBIAN_FRONTEND=noninteractive
ARG RUST_VERSION=stable

ENV CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    PATH=/usr/local/cargo/bin:$PATH \
    QBDI_BUILD_DIR=/tmp/qbdi-build \
    QBDI_RUNTIME_DIR=/opt/trace-agent/qbdi \
    TRACE_PRELOAD_OUTPUT_DIR=/opt/trace-agent/lib

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        bash \
        build-essential \
        ca-certificates \
        cmake \
        curl \
        git \
        ninja-build \
        pkg-config \
        python3 \
        python3-dev && \
    rm -rf /var/lib/apt/lists/*

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
    sh -s -- -y --profile minimal --default-toolchain "${RUST_VERSION}"

WORKDIR /src

COPY QBDI /src/QBDI
COPY trace-agent /src/trace-agent

RUN cmake -S /src/QBDI -B "${QBDI_BUILD_DIR}" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_CROSSCOMPILING=FALSE \
        -DQBDI_PLATFORM=linux \
        -DQBDI_ARCH=AARCH64 \
        -DQBDI_STATIC_LIBRARY=ON \
        -DQBDI_SHARED_LIBRARY=ON \
        -DQBDI_TOOLS_QBDIPRELOAD=ON \
        -DQBDI_TOOLS_PYQBDI=OFF \
        -DQBDI_TOOLS_FRIDAQBDI=OFF \
        -DQBDI_TEST=OFF \
        -DQBDI_BENCHMARK=OFF \
        -DQBDI_EXAMPLES=OFF \
        -DQBDI_INCLUDE_DOCS=OFF \
        -DQBDI_INCLUDE_PACKAGE=OFF \
        -DQBDI_CCACHE=OFF && \
    cmake --build "${QBDI_BUILD_DIR}" --target QBDI QBDIPreload --parallel

RUN mkdir -p \
        "${QBDI_RUNTIME_DIR}/include" \
        "${QBDI_RUNTIME_DIR}/include-shared" \
        "${QBDI_RUNTIME_DIR}/tools/QBDIPreload" && \
    cp "${QBDI_BUILD_DIR}/libQBDI.so" "${QBDI_RUNTIME_DIR}/" && \
    cp -R "${QBDI_BUILD_DIR}/include/." "${QBDI_RUNTIME_DIR}/include/" && \
    cp -R "${QBDI_BUILD_DIR}/include-shared/." "${QBDI_RUNTIME_DIR}/include-shared/" && \
    cp "${QBDI_BUILD_DIR}/tools/QBDIPreload/libQBDIPreload.a" \
        "${QBDI_RUNTIME_DIR}/tools/QBDIPreload/"

WORKDIR /src/trace-agent

RUN mkdir -p "${TRACE_PRELOAD_OUTPUT_DIR}" && \
    QBDI_INCLUDE_DIR=/src/QBDI/include \
    QBDI_LIB_DIR="${QBDI_RUNTIME_DIR}" \
    TRACE_PRELOAD_OUTPUT_DIR="${TRACE_PRELOAD_OUTPUT_DIR}" \
    cargo build --release --locked


FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        libgcc-s1 \
        libstdc++6 && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/trace-agent /opt/trace-agent
COPY --from=builder /src/trace-agent/target/release/trace-agent /usr/local/bin/trace-agent

ENV QBDI_INCLUDE_DIR=/opt/trace-agent/QBDI/include \
    QBDI_LIB_DIR=/opt/trace-agent/qbdi

COPY --from=builder /src/QBDI/include /opt/trace-agent/QBDI/include

WORKDIR /work

ENTRYPOINT ["trace-agent"]
CMD ["--help"]
