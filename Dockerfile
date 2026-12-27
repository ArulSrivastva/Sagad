# syntax=docker/dockerfile:1

FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" -o /out/sagad ./cmd/sagad \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" -o /out/sagactl ./cmd/sagactl

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=builder /out/sagad /usr/local/bin/sagad
COPY --from=builder /out/sagactl /usr/local/bin/sagactl

USER nonroot:nonroot

EXPOSE 8080 9090

ENTRYPOINT ["/usr/local/bin/sagad"]
