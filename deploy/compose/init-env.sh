#!/bin/sh
# Writes .env for Docker Compose from .env.example, with a generated POSTGRES_PASSWORD and
# LEUCHTFEUER_SECRET_KEY (64 hex characters each), readable by you only (mode 600).
#
#   sh deploy/compose/init-env.sh            # or: make compose-env
#   sh deploy/compose/init-env.sh <file>     # another target file
#
# It never overwrites an existing file and never prints the generated values.
set -eu

die() {
	echo "init-env: $*" >&2
	exit 1
}

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
example=$here/.env.example
target=${1:-$here/.env}
[ -f "$example" ] || die "$example is missing"
[ ! -e "$target" ] || die "$target exists, nothing changed (move it away to start over; its LEUCHTFEUER_SECRET_KEY decrypts the stored secrets)"

random_hex() {
	if command -v openssl >/dev/null 2>&1; then
		openssl rand -hex 32
	else
		od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
	fi
}
LF_DB_PASSWORD=$(random_hex)
LF_SECRET_KEY=$(random_hex)
if [ ${#LF_DB_PASSWORD} -ne 64 ] || [ ${#LF_SECRET_KEY} -ne 64 ]; then
	die "could not generate random values"
fi
export LF_DB_PASSWORD LF_SECRET_KEY

umask 077
tmp=$target.tmp.$$
trap 'rm -f "$tmp"' EXIT
trap 'exit 130' INT TERM
: >"$tmp" 2>/dev/null || die "could not write $tmp"
# The values reach awk through the environment, not its arguments (visible to others in the process list).
awk '
	/^POSTGRES_PASSWORD=/ { print "POSTGRES_PASSWORD=" ENVIRON["LF_DB_PASSWORD"]; db = 1; next }
	/^LEUCHTFEUER_SECRET_KEY=/ { print "LEUCHTFEUER_SECRET_KEY=" ENVIRON["LF_SECRET_KEY"]; key = 1; next }
	{ print }
	END { if (!db || !key) exit 3 }
' "$example" >"$tmp" || die "$example has no POSTGRES_PASSWORD= or LEUCHTFEUER_SECRET_KEY= line"
chmod 600 "$tmp"
# ln refuses an existing target, so a file that appeared in the meantime stays untouched.
ln "$tmp" "$target" 2>/dev/null || die "could not write $target (does it exist now?)"

cat <<EOF
Wrote $target (mode 600) with a generated POSTGRES_PASSWORD and LEUCHTFEUER_SECRET_KEY.
Back the file up with the database: without LEUCHTFEUER_SECRET_KEY the stored secrets can't be decrypted.
Optional before the first start: LEUCHTFEUER_ADMIN_PASSWORD (else the first login is admin / admin),
LEUCHTFEUER_PUBLIC_URL (else set it in the web UI). Then: docker compose up -d
EOF
