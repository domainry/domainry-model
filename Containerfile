FROM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/praxis-llm-gateway .

FROM alpine:3.22
RUN addgroup -S praxis && adduser -S -G praxis praxis
WORKDIR /app
COPY --from=build /out/praxis-llm-gateway /usr/local/bin/praxis-llm-gateway
RUN mkdir -p /app/data /app/config /var/lib/praxis-llm-gateway \
	&& chown -R praxis:praxis /app /var/lib/praxis-llm-gateway
USER praxis
EXPOSE 31940
ENTRYPOINT ["/usr/local/bin/praxis-llm-gateway"]
