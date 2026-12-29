FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go vet ./... && go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /h2c-shipper .

FROM scratch
COPY --from=build /h2c-shipper /h2c-shipper
USER 65534:65534
ENTRYPOINT ["/h2c-shipper"]
