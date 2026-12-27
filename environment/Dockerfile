# Cairn 22845 reproducible verification environment.
# Build from the deliverable root (b2_20261227/22845):
#   docker build -f environment/Dockerfile -t cairn-22845 .
#   docker run --rm cairn-22845
FROM golang:1.24-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV GOTOOLCHAIN=local \
    GOWORK=off \
    GOPROXY=off \
    GOSUMDB=off \
    GOFLAGS=-mod=mod

WORKDIR /bench

COPY starter /bench/starter
COPY reference/workspace /bench/reference/workspace
COPY variants/alt_correct/workspace /bench/variants/alt_correct/workspace
COPY verifier /bench/verifier
COPY poc /bench/poc
COPY PROBLEM.md RUBRIC.md BLOCKING_CRITERIA.md /bench/

# No network is required to build or run the verifier. `go` and `gofmt` are
# taken from the image's GOROOT and the verifier forces GOPROXY=off etc.
CMD ["python3", "verifier/verify.py", "--candidate", "reference/workspace", "--json", "/tmp/reference.score.json"]
