FROM ubuntu:24.04 AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake ninja-build ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# Tests/benchmarks are built and run in CI (see .github/workflows/ci.yml), not
# here -- this stage only needs the two release binaries, so it skips the
# Catch2/Google Benchmark FetchContent downloads entirely.
RUN cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DIEC104_BUILD_TESTS=OFF -DIEC104_BUILD_BENCH=OFF \
    && cmake --build build --target iec104-replay generate_dataset

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /src/build/iec104-replay /src/build/generate_dataset ./
ENTRYPOINT ["./iec104-replay"]
