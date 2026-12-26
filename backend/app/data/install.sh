#!/bin/sh
# Installs the Leuchtfeuer CLI (leuchtfeuer, alias lfr).
#
#   curl -fsSL https://raw.githubusercontent.com/fa-krug/leuchtfeuer/main/install.sh | sh
#   gh api -H "Accept: application/vnd.github.raw" repos/fa-krug/leuchtfeuer/contents/install.sh | sh
#   sh install.sh --from https://leuchtfeuer.example.com
#
# Sources:
#   GitHub release (default): the latest release, or LEUCHTFEUER_VERSION (vX.Y.Z). With gh installed
#     and logged in it downloads with `gh release download` (private repositories too), otherwise
#     with curl or wget from the public release URLs (LEUCHTFEUER_RELEASES_URL: a mirror of
#     https://github.com/fa-krug/leuchtfeuer/releases instead).
#   --from <server URL>: the build a Leuchtfeuer server serves (/api/v1/downloads/cli/<os>/<arch>),
#     so the CLI matches that server's version (linux and darwin).
# Every download is checked against the release's checksums.txt or the server's SHA256SUMS.
#
# Options: --from <url>, --version <vX.Y.Z> (LEUCHTFEUER_VERSION), --dir <dir>
# (LEUCHTFEUER_INSTALL_DIR, default ~/.local/bin), -h/--help.
# At the end it prints the next step: leuchtfeuer login --url <server> (the --from server, if given).
set -eu

repo=fa-krug/leuchtfeuer

die() {
	echo "leuchtfeuer install: $*" >&2
	exit 1
}

usage() {
	cat <<'EOF_USAGE'
Usage: install.sh [--from <server URL>] [--version <vX.Y.Z>] [--dir <dir>]

Installs the Leuchtfeuer CLI from the latest GitHub release (or --version, LEUCHTFEUER_VERSION),
with gh when it is logged in, or from a Leuchtfeuer server (--from). Every download is checked
against its checksums. Install directory: --dir, LEUCHTFEUER_INSTALL_DIR or ~/.local/bin.
EOF_USAGE
}

server=
version=${LEUCHTFEUER_VERSION:-}
dir=${LEUCHTFEUER_INSTALL_DIR:-${HOME:?HOME is not set}/.local/bin}
releases=${LEUCHTFEUER_RELEASES_URL:-}

while [ $# -gt 0 ]; do
	case $1 in
	--from) [ $# -ge 2 ] || die "--from needs a server URL"; server=$2; shift ;;
	--from=*) server=${1#*=} ;;
	--version) [ $# -ge 2 ] || die "--version needs a version (vX.Y.Z)"; version=$2; shift ;;
	--version=*) version=${1#*=} ;;
	--dir) [ $# -ge 2 ] || die "--dir needs a directory"; dir=$2; shift ;;
	--dir=*) dir=${1#*=} ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown argument: $1 (see --help)" ;;
	esac
	shift
done
[ -n "$dir" ] || die "the install directory is empty"

case $(uname -s) in
Linux) os=linux ;;
Darwin) os=darwin ;;
MINGW* | MSYS* | CYGWIN*) os=windows ;;
*) die "unsupported operating system: $(uname -s)" ;;
esac
case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*) die "unsupported architecture: $(uname -m)" ;;
esac
# A shell under Rosetta reports x86_64 on Apple silicon: take the native build.
if [ "$os" = darwin ] && [ "$arch" = amd64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
	arch=arm64
fi
exe=
[ "$os" != windows ] || exe=.exe

# get <url> <file>: https stays https (no redirect to plain http).
get() {
	if command -v curl >/dev/null 2>&1; then
		case $1 in
		https://*) curl -fsSL --proto =https --proto-redir =https --connect-timeout 10 --max-time 300 -o "$2" "$1" ;;
		*) curl -fsSL --connect-timeout 10 --max-time 300 -o "$2" "$1" ;;
		esac
	elif command -v wget >/dev/null 2>&1; then
		wget -q -T 300 -O "$2" "$1"
	else
		die "neither curl nor wget is installed"
	fi
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha256 -r "$1" | cut -d' ' -f1
	else
		die "no sha256 tool found (sha256sum, shasum or openssl)"
	fi
}

# verify <file> <checksums file> <entry>: the file's sha256 is the one listed for <entry>.
verify() {
	want=$(awk -v e="$3" '$2 == e || $2 == "*" e { print $1; exit }' "$2")
	[ -n "$want" ] || die "$3 is not listed in the checksums"
	got=$(sha256 "$1")
	[ "$got" = "$want" ] || die "checksum mismatch for $3: expected $want, got $got"
}

# unpack <archive> <member> <dir>: one member of a .tar.gz or .zip into <dir>. Without unzip (Git
# for Windows may lack it) the zip goes to Windows' own tar (bsdtar, Windows 10 and later).
unpack() {
	case $1 in
	*.zip)
		if command -v unzip >/dev/null 2>&1; then
			unzip -o -q "$1" "$2" -d "$3"
		else
			wtar=tar
			if [ -n "${SYSTEMROOT:-}" ] && command -v cygpath >/dev/null 2>&1; then
				wtar="$(cygpath -u "$SYSTEMROOT")/System32/tar.exe"
			fi
			"$wtar" -xf "$1" -C "$3" "$2"
		fi
		;;
	*) tar -xzf "$1" -C "$3" "$2" ;;
	esac
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/leuchtfeuer.XXXXXX") || die "could not create a temporary directory"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM
bin="$tmp/leuchtfeuer$exe"

if [ -n "$server" ]; then
	server=${server%/}
	case $server in
	https://* | file://*) ;;
	http://*) echo "leuchtfeuer install: warning: $server is plain http; use https outside a lab" >&2 ;;
	*) die "--from needs an http(s) URL, got $server" ;;
	esac
	[ "$os" != windows ] || die "the server serves linux and darwin builds; on Windows install from the GitHub release (without --from)"
	[ -z "$version" ] || echo "leuchtfeuer install: the server serves its own version, ignoring $version" >&2
	echo "Downloading the Leuchtfeuer CLI ($os/$arch) from $server"
	get "$server/api/v1/downloads/cli/$os/$arch" "$bin" || die "download failed: $server/api/v1/downloads/cli/$os/$arch"
	get "$server/api/v1/downloads/cli/SHA256SUMS" "$tmp/SHA256SUMS" || die "download failed: $server/api/v1/downloads/cli/SHA256SUMS"
	verify "$bin" "$tmp/SHA256SUMS" "$os-$arch/leuchtfeuer"
else
	if [ -n "$version" ]; then
		case $version in
		v*) tag=$version ;;
		*) tag=v$version ;;
		esac
		case $tag in
		*[!0-9A-Za-z.+-]*) die "the version must look like vX.Y.Z, got $version" ;;
		v[0-9]*.[0-9]*.[0-9]*) ;;
		*) die "the version must look like vX.Y.Z, got $version" ;;
		esac
	else
		tag=
	fi
	if [ -z "$releases" ] && command -v gh >/dev/null 2>&1 && gh auth status --hostname github.com >/dev/null 2>&1; then
		via="gh ($repo)"
		# fetch <asset>: one asset of the release (the latest one without a tag)
		fetch() {
			# shellcheck disable=SC2086 # $tag is empty (latest release) or one word
			gh release download $tag -R "$repo" -p "$1" -D "$tmp" --clobber >/dev/null ||
				die "gh release download ${tag:-(latest)} $1 failed for $repo"
		}
	else
		base=${releases:-https://github.com/$repo/releases}
		base=${base%/}
		via=$base
		fetch() {
			if [ -n "$tag" ]; then url="$base/download/$tag/$1"; else url="$base/latest/download/$1"; fi
			get "$url" "$tmp/$1" ||
				die "download failed: $url (a private repository needs gh: gh auth login; or install from a server: --from <url>)"
		}
	fi
	fetch checksums.txt
	# The asset name carries the version: leuchtfeuer_<version>_<os>_<arch>.tar.gz (.zip on Windows).
	ext=tar.gz
	[ "$os" != windows ] || ext=zip
	asset=$(awk -v s="_${os}_${arch}.$ext" '{ n = $2; sub(/^\*/, "", n) } n ~ /^leuchtfeuer_/ && substr(n, length(n) - length(s) + 1) == s { print n; exit }' "$tmp/checksums.txt")
	[ -n "$asset" ] || die "the release has no build for $os/$arch"
	if [ -z "$tag" ]; then
		# Pin the rest of the download to the release checksums.txt came from.
		tag=v${asset#leuchtfeuer_}
		tag=${tag%"_${os}_${arch}.$ext"}
	fi
	echo "Downloading the Leuchtfeuer CLI $tag ($os/$arch) via $via"
	fetch "$asset"
	verify "$tmp/$asset" "$tmp/checksums.txt" "$asset"
	unpack "$tmp/$asset" "leuchtfeuer$exe" "$tmp" || die "could not unpack $asset"
fi

chmod 0755 "$bin"
out=$("$bin" version 2>&1) || die "the downloaded CLI does not run on this machine: $out"

mkdir -p "$dir" || die "could not create $dir"
dest="$dir/leuchtfeuer$exe"
# Copy next to the target, then rename: replaces a running binary atomically.
if ! { cp "$bin" "$dest.$$" && chmod 0755 "$dest.$$" && mv -f "$dest.$$" "$dest"; }; then
	rm -f "$dest.$$"
	die "could not write $dest"
fi
if [ "$os" != windows ] && { [ ! -e "$dir/lfr" ] || [ -L "$dir/lfr" ]; }; then
	ln -sf leuchtfeuer "$dir/lfr"
fi
echo "Installed $(printf '%s\n' "$out" | head -n 1) to $dest"

case :${PATH:-}: in
*:"$dir":*)
	found=$(command -v leuchtfeuer 2>/dev/null || true)
	if [ -n "$found" ] && [ "$found" != "$dest" ]; then
		echo "Note: $found comes first on PATH and shadows $dest"
	fi
	;;
*)
	echo "Add $dir to your PATH: put this line into your shell profile (~/.zshrc, ~/.bashrc or ~/.profile)"
	# shellcheck disable=SC2016 # printed for the user, expanded by their shell
	printf '  export PATH="%s:$PATH"\n' "$dir"
	;;
esac

# The next step: log this machine in (browser login, device code without a browser).
if [ -n "$server" ]; then
	printf 'Next: leuchtfeuer login --url %s\n' "$server"
else
	echo "Next: leuchtfeuer login --url https://your-leuchtfeuer"
fi
