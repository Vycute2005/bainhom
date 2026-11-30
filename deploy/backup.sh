#!/usr/bin/env bash
# Chạy trên VM db: crontab -e  =>  0 2 * * * /opt/backup.sh
set -euo pipefail
D=/var/backups/pg; mkdir -p "$D"
sudo -u postgres pg_dump appdb | gzip > "$D/appdb-$(date +%F).sql.gz"
rsync -a "$D"/ deploy@10.10.20.10:/var/backups/db/     # sang máy khác (web)
find "$D" -name '*.sql.gz' -mtime +7 -delete
# Khôi phục:  gunzip -c appdb-YYYY-MM-DD.sql.gz | sudo -u postgres psql appdb
