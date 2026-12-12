FROM golang:1.27 AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /stallhound ./cmd/stallhound

# openssh-client is only needed by the wan_capture and gateway plugins.
FROM alpine:3.23
RUN apk add --no-cache ca-certificates openssh-client
COPY --from=build /stallhound /usr/local/bin/stallhound
ENTRYPOINT ["stallhound"]
CMD ["run", "-config", "/etc/stallhound/config.yaml"]
