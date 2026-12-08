#!/bin/sh
# Docker entrypoint wrapper invoked on initial empty-volume PostgreSQL startup.
# Runs init_roles.sh in a child bash shell so grants.sql and default_privileges.sql
# execute strictly after roles exist, regardless of file permission bits on Windows mounts.
bash /opt/finguard/db/init_roles.sh
