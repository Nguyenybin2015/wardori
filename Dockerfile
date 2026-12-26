FROM node:26-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build -- --outDir /out

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /out internal/server/dist
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /wardori ./cmd/wardori

FROM debian:bookworm-slim
# A corrupted download fails its checksum; fetch it again instead of failing the build.
RUN for i in 1 2 3; do apt-get update && apt-get install -y --no-install-recommends ca-certificates git && break; \
      [ "$i" = 3 ] && exit 1; apt-get clean; sleep 2; done \
 && rm -rf /var/lib/apt/lists/* \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
 && useradd --uid 10001 --create-home wardori
COPY --from=build /wardori /usr/local/bin/wardori
USER wardori
ENV WARDORI_HOME=/home/wardori/.wardori
RUN wardori tools install && mkdir -p /home/wardori/.cache
VOLUME /home/wardori/.cache
EXPOSE 8686
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8686 && printf 'GET /healthz HTTP/1.0\\r\\n\\r\\n' >&3 && grep -q ' 200 ' <&3"]
LABEL io.modelcontextprotocol.server.name="io.github.Nguyenybin2015/wardori"
ENTRYPOINT ["wardori"]
CMD ["serve"]
