#include "SystemInfo.h"

#include <FindDirectory.h>
#include <NetworkAddress.h>
#include <NetworkDevice.h>
#include <NetworkInterface.h>
#include <NetworkRoster.h>
#include <NetworkRoute.h>
#include <Path.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include <fstream>
#include <set>
#include <sstream>

#include "kernel/KernelPrivate.h"


std::string
TeamPaths::Path(team_id team)
{
	image_info info;
	int32 cookie = 0;
	while (get_next_image_info(team, &cookie, &info) == B_OK) {
		if (info.type == B_APP_IMAGE)
			return info.name;
	}
	return "";
}


bool
TeamPaths::IsAlive(team_id team)
{
	team_info info;
	return get_team_info(team, &info) == B_OK;
}


namespace SystemInfo {

static std::string
resolv_conf()
{
	BPath path;
	if (find_directory(B_SYSTEM_SETTINGS_DIRECTORY, &path) != B_OK)
		return "/boot/system/settings/network/resolv.conf";
	path.Append("network/resolv.conf");
	return path.Path();
}


std::vector<ps::IpKey>
DnsServers()
{
	std::vector<ps::IpKey> servers;
	std::ifstream in(resolv_conf());
	std::string line;
	while (std::getline(in, line)) {
		std::istringstream words(line);
		std::string key, value;
		words >> key >> value;
		ps::IpKey address;
		if (key == "nameserver" && ps::IpKey::Parse(value, address))
			servers.push_back(address);
	}
	return servers;
}


time_t
DnsServersChanged()
{
	struct stat st;
	return stat(resolv_conf().c_str(), &st) == 0 ? st.st_mtime : 0;
}


static ps::IpKey
key_of(const sockaddr* address)
{
	ps::IpKey key;
	if (address->sa_family == AF_INET) {
		key = ps::IpKey::FromV4(ntohl(((const sockaddr_in*)address)->sin_addr.s_addr));
	} else if (address->sa_family == AF_INET6) {
		key = ps::IpKey::FromV6Bytes(
			((const sockaddr_in6*)address)->sin6_addr.s6_addr);
	}
	return key;
}


static uint16
port_of(const sockaddr* address)
{
	if (address->sa_family == AF_INET)
		return ntohs(((const sockaddr_in*)address)->sin_port);
	if (address->sa_family == AF_INET6)
		return ntohs(((const sockaddr_in6*)address)->sin6_port);
	return 0;
}


std::vector<ps::IpKey>
OwnAddresses()
{
	std::vector<ps::IpKey> addresses;
	BNetworkRoster& roster = BNetworkRoster::Default();
	BNetworkInterface interface;
	uint32 cookie = 0;
	while (roster.GetNextInterface(&cookie, interface) == B_OK) {
		for (int32 i = 0; i < interface.CountAddresses(); i++) {
			BNetworkInterfaceAddress address;
			if (interface.GetAddressAt(i, address) == B_OK
				&& !address.Address().IsEmpty())
				addresses.push_back(key_of(&address.Address().SockAddr()));
		}
	}
	return addresses;
}


static std::string
hardware_address_of_gateway(const BNetworkAddress& gateway)
{
	if (gateway.Family() != AF_INET)
		return "";
	arp_control control;
	memset(&control, 0, sizeof(control));
	control.address = ((const sockaddr_in&)gateway.SockAddr()).sin_addr.s_addr;
	if (_kern_generic_syscall(ARP_SYSCALLS, ARP_GET_ENTRY, &control,
			sizeof(control)) != B_OK)
		return "";
	char text[32];
	const uint8* e = control.ethernet_address;
	snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x", e[0], e[1],
		e[2], e[3], e[4], e[5]);
	return strcmp(text, "00:00:00:00:00:00") == 0 ? "" : text;
}


std::vector<ps::ConnectedNetwork>
ConnectedNetworks()
{
	std::vector<ps::ConnectedNetwork> networks;
	std::set<std::string> seen;
	BNetworkRoster& roster = BNetworkRoster::Default();
	BNetworkInterface interface;
	uint32 cookie = 0;
	while (roster.GetNextInterface(&cookie, interface) == B_OK) {
		if ((interface.Flags() & IFF_LOOPBACK) != 0
			|| (interface.Flags() & IFF_UP) == 0)
			continue;
		BNetworkRoute route;
		if ((interface.GetDefaultRoute(AF_INET, route) != B_OK
				&& interface.GetDefaultRoute(AF_INET6, route) != B_OK)
			|| route.Gateway() == NULL)
			continue;
		BNetworkAddress gateway(*route.Gateway());

		ps::ConnectedNetwork net;
		BNetworkDevice device(interface.Name());
		wireless_network wireless;
		uint32 wirelessCookie = 0;
		if (device.IsWireless()
			&& device.GetNextAssociatedNetwork(wirelessCookie, wireless) == B_OK
			&& wireless.name[0] != '\0') {
			std::string ssid(wireless.name, strnlen(wireless.name, 32));
			net.id = "wifi:" + ssid;
			net.name = ssid;
		} else {
			const std::string mac = hardware_address_of_gateway(gateway);
			const std::string address = key_of(&gateway.SockAddr()).ToString();
			// the ARP entry may not be there yet right after connecting:
			// count the network as not yet identified then
			net.known = !mac.empty();
			net.id = mac.empty() ? "gw:" + address : "mac:" + mac;
			net.name = "Wired network via " + address;
		}
		if (seen.insert(net.id).second)
			networks.push_back(net);
	}
	return networks;
}


std::vector<LiveSocket>
LiveSockets()
{
	std::vector<net_stat> stats;
	for (int family : {AF_INET, AF_INET6}) {
		uint32 cookie = 0;
		net_stat stat;
		while (_kern_get_next_socket_stat(family, &cookie, &stat) == B_OK)
			stats.push_back(stat);
	}
	std::set<std::pair<int, uint16>> listening;
	for (const net_stat& s : stats) {
		if (s.peer.ss_len == 0 && strcmp(s.state, "listen") == 0)
			listening.insert({s.family, port_of((const sockaddr*)&s.address)});
	}
	std::vector<LiveSocket> sockets;
	for (const net_stat& s : stats) {
		if (s.peer.ss_len == 0 || (s.type != SOCK_STREAM && s.type != SOCK_DGRAM))
			continue;
		LiveSocket live;
		live.team = s.owner;
		live.type = s.type;
		live.peer = s.peer;
		live.remote = key_of((const sockaddr*)&s.peer);
		if (live.remote.IsLoopback())
			continue;
		live.remotePort = port_of((const sockaddr*)&s.peer);
		live.localPort = port_of((const sockaddr*)&s.address);
		live.incoming = s.type == SOCK_STREAM
			&& listening.count({s.family, live.localPort}) > 0;
		sockets.push_back(live);
	}
	return sockets;
}


std::string
BootId()
{
	system_info info;
	get_system_info(&info);
	// boot_time: microseconds since the epoch, fixed for this boot
	return std::to_string(info.boot_time / 1000000);
}


std::string
SettingsDirectory()
{
	BPath path;
	if (find_directory(B_USER_SETTINGS_DIRECTORY, &path, true) != B_OK)
		return "/boot/home/config/settings/PowerSnitch";
	path.Append("PowerSnitch");
	return path.Path();
}


std::string
OwnPath()
{
	image_info info;
	int32 cookie = 0;
	while (get_next_image_info(B_CURRENT_TEAM, &cookie, &info) == B_OK) {
		if (info.type == B_APP_IMAGE)
			return info.name;
	}
	return "";
}

}	// namespace SystemInfo
