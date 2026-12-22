FROM golang:1.25-alpine AS builder

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o autosre ./cmd/autosre

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /build/autosre /usr/local/bin/autosre

USER nonroot:nonroot
EXPOSE 8080

ENTRYPOINT ["autosre"]
CMD ["serve"]
