#!/bin/sh

[ -x /usr/sbin/minirj ] || exit 0

. /lib/functions.sh
. /usr/share/minirj/credentials.sh
. ../netifd-proto.sh
init_proto "$@"

proto_minirj_init_config() {
	proto_config_add_string "username"
	proto_config_add_string "password"
	proto_config_add_string "service_name"
	proto_config_add_string "service_hex"
	proto_config_add_int "vlan"
	proto_config_add_string "dhcp_mode"
	proto_config_add_string "dhcp_target"
	proto_config_add_string "auth_device"
	proto_config_add_string "l3_device"
	proto_config_add_string "health_host"
	proto_config_add_int "health_port"
	proto_config_add_boolean "health_check"
}

proto_minirj_setup() {
	local config="$1"
	local iface="$2"

	local username password service_name service_hex vlan dhcp_mode dhcp_target auth_device l3_device health_host health_port health_check
	json_get_vars username password service_name service_hex vlan dhcp_mode dhcp_target auth_device l3_device health_host health_port health_check

	case "$config" in ''|*[!a-zA-Z0-9_-]*) return 1;; esac
	minirj_credentials "/var/run/minirj/netifd-$config.conf" "$username" "$password" || return 1
	set -- /usr/sbin/minirj -i "${auth_device:-$iface}" -c "/var/run/minirj/netifd-$config.conf"
	[ -n "$service_name" ] && set -- "$@" --service-name "$service_name"
	[ -n "$service_hex" ] && set -- "$@" --service-hex "$service_hex"
	[ -n "$vlan" ] && set -- "$@" --vlan "$vlan"

	case "$dhcp_mode" in
		public)
			set -- "$@" --l3-interface "$iface" --dhcp-mode public --dhcp-target "$config"
			;;
		""|ubus)
			set -- "$@" --l3-interface "${l3_device:-$iface}"
			dhcp_target="${dhcp_target:-wan}"

			if [ "$dhcp_target" = "$config" ]; then
				logger -t minirj -p err "$config: dhcp_target cannot be the same as the auth interface '$config'; use separate L3 interface (e.g. wan with auto='0')"
				proto_notify_error "$config" "INVALID_DHCP_TARGET"
				return 1
			fi

			if [ "$dhcp_target" != "none" ] && [ "$dhcp_target" != "0" ]; then
				set -- "$@" --dhcp-mode ubus --dhcp-target "$dhcp_target"
			else
				set -- "$@" --dhcp-mode none
			fi
			;;
		*)
			proto_notify_error "$config" "INVALID_DHCP_MODE"
			return 1
			;;
	esac

	if [ "$health_check" = "0" ]; then
		set -- "$@" --no-health
	else
		set -- "$@" --health-mark
		[ -n "$health_host" ] && set -- "$@" --health-host "$health_host"
		[ -n "$health_port" ] && set -- "$@" --health-port "$health_port"
	fi

	proto_run_command "$config" "$@"
}

proto_minirj_teardown() {
	local interface="$1"
	local dhcp_mode dhcp_target
	json_get_vars dhcp_mode dhcp_target
	dhcp_target="${dhcp_target:-wan}"

	if [ "${dhcp_mode:-ubus}" = "ubus" ] && [ "$dhcp_target" != "$interface" ] && [ "$dhcp_target" != "none" ] && [ "$dhcp_target" != "0" ]; then
		ubus call network.interface."$dhcp_target" down 2>/dev/null || true
	fi

	proto_kill_command "$interface"
	rm -f "/var/run/minirj/netifd-$interface.conf"
}

add_protocol minirj
