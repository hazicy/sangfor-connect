# get modules, if they don't change the cache can be used for faster builds
FROM --platform=$BUILDPLATFORM golang:1.25 AS base
ENV GO111MODULE=on
ENV CGO_ENABLED=0
ENV GOOS=linux
ARG VERSION=dev
ARG COMMIT_ID
# RUN go env -w GOPROXY=https://goproxy.cn,direct

WORKDIR /src
COPY go.* .
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

# build the application
FROM base AS build
ARG TARGETARCH
# temp mount all files instead of loading into image with COPY
# temp mount module cache
# temp mount go build cache
RUN --mount=target=. \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    GOARCH="${TARGETARCH}" go build -v -o /app/sconnect -trimpath \
    -ldflags "-s -w -buildid= -X main.sconnectVersion=${VERSION} -X main.CommitID=${COMMIT_ID}" .

# Import the binary from build stage
FROM gcr.io/distroless/static AS prd
WORKDIR /home/nonroot
COPY --from=build /app/sconnect /home/nonroot
ENTRYPOINT ["/home/nonroot/sconnect"]
