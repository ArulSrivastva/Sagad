# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=v0.1.0-alpha
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" -o /out/sagad ./cmd/sagad \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" -o /out/sagactl ./cmd/sagactl

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/sagad /usr/local/bin/sagad
COPY --from=builder /out/sagactl /usr/local/bin/sagactl

USER nonroot:nonroot

EXPOSE 8080 9090

ENTRYPOINT ["/usr/local/bin/sagad"]
