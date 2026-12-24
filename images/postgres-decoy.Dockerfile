FROM postgres:16-alpine
COPY images/postgres-decoy/entrypoint.sh /usr/local/bin/falsedoor-postgres-entrypoint
RUN chmod 0555 /usr/local/bin/falsedoor-postgres-entrypoint \
 && mkdir -p /var/log/falsedoor \
 && chown postgres:postgres /var/log/falsedoor
ENTRYPOINT ["/usr/local/bin/falsedoor-postgres-entrypoint"]
CMD ["postgres"]
