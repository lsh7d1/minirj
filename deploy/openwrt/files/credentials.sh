minirj_credentials() (
	local LC_ALL=C value
	for value in "$2" "$3"; do
		case "$value" in
			''|*'
'*|*"$(printf '\r')"*) logger -t minirj -p err 'Credentials must be non-empty single lines'; return 1;;
		esac
		[ "${#value}" -le 64 ] || { logger -t minirj -p err 'Credential exceeds 64 bytes'; return 1; }
	done
	umask 077
	mkdir -p /var/run/minirj && chmod 700 /var/run/minirj || return 1
	printf 'USERNAME="%s"\nPASSWORD="%s"\n' "$2" "$3" > "$1.tmp" && mv -f "$1.tmp" "$1"
)
