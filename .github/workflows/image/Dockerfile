# Minimal adarga image: the binary only. Build context must contain the
# x86_64 musl binary renamed to `adarga`.
#
# The image intentionally runs as root (no USER directive): adarga
# manages system configuration on the host — opening /etc paths, the
# /var/lib/adarga journal, systemctl — and requires root for apply and
# rollback. Read-only commands (doctor, audit, report, rules) work as
# any user; for those, run the image with `--user` if you prefer.
FROM scratch
COPY adarga /usr/local/bin/adarga
ENTRYPOINT ["/usr/local/bin/adarga"]
