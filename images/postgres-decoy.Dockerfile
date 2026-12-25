# Base images are pinned to multi-arch digests so a release can be rebuilt; bump them on purpose.
FROM postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
COPY images/postgres-decoy/entrypoint.sh /usr/local/bin/falsedoor-postgres-entrypoint
RUN chmod 0555 /usr/local/bin/falsedoor-postgres-entrypoint \
 && mkdir -p /var/log/falsedoor \
 && chown postgres:postgres /var/log/falsedoor
ENTRYPOINT ["/usr/local/bin/falsedoor-postgres-entrypoint"]
CMD ["postgres"]
