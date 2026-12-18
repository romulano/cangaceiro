FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/lab ./lab

FROM alpine:3.20
RUN adduser -D -u 10001 lab
COPY --from=build /out/lab /usr/local/bin/lab
USER lab
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/lab"]
CMD ["-p", "8080", "-interno", "8081"]
