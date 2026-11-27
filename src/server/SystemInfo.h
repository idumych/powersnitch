// What the server asks Haiku about: the program behind a team, the DNS
// servers, own addresses, the connected networks, the live sockets.
#pragma once

#include <OS.h>
#include <sys/socket.h>

#include <string>
#include <vector>

#include "Address.h"
#include "Profiles.h"

// Team -> executable path. Not cached: exec() keeps the team but runs
// another program.
namespace TeamPaths {
	std::string Path(team_id team);
	bool IsAlive(team_id team);
}

struct LiveSocket {
	team_id team;
	int type;				// SOCK_STREAM, SOCK_DGRAM
	bool incoming;			// accepted on a listening port
	sockaddr_storage peer;
	ps::IpKey remote;
	uint16 remotePort;
	uint16 localPort;
};

namespace SystemInfo {
	// "nameserver" lines of the system's resolv.conf
	std::vector<ps::IpKey> DnsServers();
	// modification time of resolv.conf, to notice changes
	time_t DnsServersChanged();
	std::vector<ps::IpKey> OwnAddresses();
	// Networks with a default route: Wi-Fi by its name (SSID), wired ones
	// by the gateway's hardware address (from the ARP cache), else by the
	// gateway's address.
	std::vector<ps::ConnectedNetwork> ConnectedNetworks();
	// Connected IP sockets of other programs (not loopback).
	std::vector<LiveSocket> LiveSockets();
	// identifies this boot (for rules "until restart")
	std::string BootId();
	std::string SettingsDirectory();
	std::string OwnPath();
}
