# Backing up a self-hosted server

A self-hosted Standard Notes server keeps state in two places: the MySQL database and the
uploads directory used by the files service. Back up both together so they stay consistent.

## Database

```bash
docker compose exec db sh -c 'exec mysqldump --single-transaction -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" "$MYSQL_DATABASE"' > standardnotes-$(date +%F).sql
```

## Uploaded files

```bash
tar -czf uploads-$(date +%F).tar.gz ./uploads
```

## Restoring

1. Stop the server: `docker compose down`
2. Restore the SQL dump into a fresh database container.
3. Unpack the uploads archive into `./uploads`.
4. Start the server again: `docker compose up -d`

Everything stored on the server is end-to-end encrypted, so a backup is only useful together with
the account's credentials. Keep backups off the host that runs the server.
