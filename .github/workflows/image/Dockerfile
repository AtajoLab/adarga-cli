# Minimal adarga image: the binary only. Build context must contain the
# x86_64 musl binary renamed to `adarga`.
FROM scratch
COPY adarga /usr/local/bin/adarga
ENTRYPOINT ["/usr/local/bin/adarga"]
