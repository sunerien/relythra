# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
# Keep dependency layers common and compile shared packages once per builder.
ARG BINARY=relythra-api
RUN --mount=type=cache,id=relythra-go-build,target=/root/.cache/go-build,sharing=locked \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/service "./cmd/${BINARY}"

FROM alpine:3.22
RUN apk upgrade --no-cache
RUN addgroup -S -g 10001 relythra \
    && adduser -S -D -H -u 10001 -G relythra relythra \
    && apk add --no-cache su-exec
COPY --from=build /out/service /usr/local/bin/relythra
COPY --chmod=0755 deploy/docker/entrypoint.sh /usr/local/bin/relythra-entrypoint
ENTRYPOINT ["/usr/local/bin/relythra-entrypoint"]
