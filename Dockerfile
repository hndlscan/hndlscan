# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/hndlscan ./cmd/hndlscan

FROM alpine:3
# git is needed for history scanning. Mounted repositories are usually owned by
# another UID, so git's ownership check is relaxed inside this single-purpose,
# read-only container.
RUN apk add --no-cache git ca-certificates \
 && git config --system --add safe.directory '*' \
 && adduser -D -u 10001 scanner
COPY --from=build /out/hndlscan /usr/local/bin/hndlscan
USER scanner
WORKDIR /repo
ENTRYPOINT ["/usr/local/bin/hndlscan"]
CMD ["scan", "/repo"]
