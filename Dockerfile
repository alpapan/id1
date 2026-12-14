# Two distinct args, not one: the build stage's base (golang) and the runtime
# stage's base (distroless) come from different public registries, so a single
# shared arg cannot default correctly to both at once. Each defaults to its real
# upstream registry so a bare `docker build` (a standalone clone, or
# annot8r_id1's separate build script) resolves both stages unchanged. Curatorium's
# own build overrides both via skaffold.yaml.template's buildArgs, pointing every
# base image at its resolved local registry mirror instead.
ARG GOLANG_REGISTRY_HOST=docker.io
ARG DISTROLESS_REGISTRY_HOST=gcr.io
FROM ${GOLANG_REGISTRY_HOST}/golang:1.25@sha256:54b6b88db6fe375c6676625d87d668273f85c6d09153635d0cbba89cba7a207a AS build

# Go build tags. Empty by default so an unparameterised build (e.g. a bare
# `docker build` outside skaffold, or annot8r_id1's separate build script)
# carries neither the arbitrary-ORCID /auth/test_user mint (`testmint`) nor the
# demo-identity /auth/unauth_demo mint (`curatoriumdemo`) - the fail-closed
# default for both capabilities. Curatorium's build always passes GO_TAGS with
# `curatoriumdemo` included (see commands_build.py's id1_go_tags), since the
# four demo pages depend on that mint in every Curatorium environment,
# production included.
ARG GO_TAGS=""

# Copy id1 library source (package github.com/qodex/id1)
WORKDIR /go/src/app
COPY . .

# Build the main binary from the committed main module (main-module/go.mod and go.sum),
# which replaces github.com/qodex/id1 with the library one directory up. -mod=readonly
# refuses a go.sum that does not cover every module the build needs. The version string
# is the tracked main-module/version file.
RUN cp main.go_ main-module/main.go && \
    cd main-module && \
    CGO_ENABLED=0 go build -mod=readonly -tags="${GO_TAGS}" \
        -ldflags="-X main.version=$(cat version)" -o /go/bin/app .

FROM ${DISTROLESS_REGISTRY_HOST}/distroless/static-debian12:nonroot@sha256:52dcfbabb7457ea47c82f6e13af8c8a4a1d9f7b0145142b3ecab20f2b888411d
LABEL org.opencontainers.image.base.name="gcr.io/distroless/static-debian12:nonroot"
LABEL org.opencontainers.image.base.digest="sha256:52dcfbabb7457ea47c82f6e13af8c8a4a1d9f7b0145142b3ecab20f2b888411d"

COPY --from=build /go/bin/app /
CMD ["/app"]
