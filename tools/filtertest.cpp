/*
 * filtertest — a minimal server for the Renku connection filter
 * (headers/private/net/net_filter.h), for testing the kernel hook.
 *
 *   filtertest [-d ADDR[:PORT]]... [-D TEAMNAME]... [-n] [-w SECONDS]
 *
 *   -d ADDR[:PORT]  deny connections to/from this IPv4/IPv6 address (any port
 *                   if none; IPv6 as [addr]:port)
 *   -D NAME         deny every connection of teams whose args contain NAME
 *   -n              never answer (tests the kernel's timeout)
 *   -w SECONDS      wait this long before each answer (tests holding)
 *   -a ADDR[:PORT]  on start, cut established connections to ADDR, then go on
 *   -S N            stop reading the port after N messages (a stalled server)
 *
 * Everything else is allowed. Each request is printed as one line:
 *   #ID out|in tcp|udp team TEAM (ARGS) LOCAL -> REMOTE: allow|deny
 * and each copied DNS message as
 *   dns query|answer team TEAM LOCAL <-> SERVER id 0xID [NAME -> ADDRESSES]
 * Build in the guest (with the core's DNS reader):
 *   g++ -O2 -std=c++17 -I<renku>/headers/private/net -I<powersnitch>/src/core \
 *       filtertest.cpp <powersnitch>/src/core/{Dns,Address}.cpp -o filtertest -lnetwork
 */

#include <OS.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>
#include <vector>

#include <net_filter.h>

#include "Dns.h"


static bool
parse_address(const char* text, sockaddr_storage& out)
{
	memset(&out, 0, sizeof(out));
	std::string s(text);
	int port = 0;
	std::string host = s;
	if (s[0] == '[') {
		size_t end = s.find(']');
		if (end == std::string::npos)
			return false;
		host = s.substr(1, end - 1);
		if (end + 1 < s.size() && s[end + 1] == ':')
			port = atoi(s.c_str() + end + 2);
	} else if (s.find(':') == s.rfind(':') && s.find(':') != std::string::npos) {
		host = s.substr(0, s.find(':'));
		port = atoi(s.c_str() + s.find(':') + 1);
	}

	sockaddr_in* in4 = (sockaddr_in*)&out;
	sockaddr_in6* in6 = (sockaddr_in6*)&out;
	if (inet_pton(AF_INET, host.c_str(), &in4->sin_addr) == 1) {
		in4->sin_len = sizeof(sockaddr_in);
		in4->sin_family = AF_INET;
		in4->sin_port = htons(port);
		return true;
	}
	if (inet_pton(AF_INET6, host.c_str(), &in6->sin6_addr) == 1) {
		in6->sin6_len = sizeof(sockaddr_in6);
		in6->sin6_family = AF_INET6;
		in6->sin6_port = htons(port);
		return true;
	}
	return false;
}


static std::string
format_address(const sockaddr_storage& address)
{
	char buffer[INET6_ADDRSTRLEN + 16] = "-";
	char host[INET6_ADDRSTRLEN];
	if (address.ss_family == AF_INET) {
		const sockaddr_in* in4 = (const sockaddr_in*)&address;
		inet_ntop(AF_INET, &in4->sin_addr, host, sizeof(host));
		snprintf(buffer, sizeof(buffer), "%s:%u", host, ntohs(in4->sin_port));
	} else if (address.ss_family == AF_INET6) {
		const sockaddr_in6* in6 = (const sockaddr_in6*)&address;
		inet_ntop(AF_INET6, &in6->sin6_addr, host, sizeof(host));
		snprintf(buffer, sizeof(buffer), "[%s]:%u", host, ntohs(in6->sin6_port));
	}
	return buffer;
}


static bool
matches(const sockaddr_storage& pattern, const sockaddr_storage& address)
{
	if (pattern.ss_family != address.ss_family)
		return false;
	if (pattern.ss_family == AF_INET) {
		const sockaddr_in* a = (const sockaddr_in*)&pattern;
		const sockaddr_in* b = (const sockaddr_in*)&address;
		return a->sin_addr.s_addr == b->sin_addr.s_addr
			&& (a->sin_port == 0 || a->sin_port == b->sin_port);
	}
	const sockaddr_in6* a = (const sockaddr_in6*)&pattern;
	const sockaddr_in6* b = (const sockaddr_in6*)&address;
	return memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(in6_addr)) == 0
		&& (a->sin6_port == 0 || a->sin6_port == b->sin6_port);
}


int
main(int argc, char** argv)
{
	std::vector<sockaddr_storage> denied;
	std::vector<std::string> deniedTeams;
	bool neverAnswer = false;
	int delay = 0;
	const char* abortAddress = NULL;
	int stallAfter = -1;

	int opt;
	while ((opt = getopt(argc, argv, "d:D:nw:a:S:")) != -1) {
		switch (opt) {
			case 'd':
			{
				sockaddr_storage address;
				if (!parse_address(optarg, address)) {
					fprintf(stderr, "bad address: %s\n", optarg);
					return 2;
				}
				denied.push_back(address);
				break;
			}
			case 'D': deniedTeams.push_back(optarg); break;
			case 'n': neverAnswer = true; break;
			case 'w': delay = atoi(optarg); break;
			case 'a': abortAddress = optarg; break;
			case 'S': stallAfter = atoi(optarg); break;
			default:
				fprintf(stderr, "usage: %s [-d ADDR[:PORT]]... [-D NAME]... "
					"[-n] [-w SECONDS] [-a ADDR[:PORT]]\n", argv[0]);
				return 2;
		}
	}

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	port_id port = create_port(64, "filtertest requests");
	if (fd < 0 || port < 0) {
		perror("setup");
		return 1;
	}
	if (ioctl(fd, NET_FILTER_REGISTER, &port, sizeof(port)) != 0) {
		perror("NET_FILTER_REGISTER");
		return 1;
	}
	printf("registered port %" B_PRId32 "\n", port);
	fflush(stdout);

	if (abortAddress != NULL) {
		net_filter_abort abort;
		memset(&abort, 0, sizeof(abort));
		abort.team = -1;
		if (!parse_address(abortAddress, abort.remote)) {
			fprintf(stderr, "bad address: %s\n", abortAddress);
			return 2;
		}
		if (ioctl(fd, NET_FILTER_ABORT, &abort, sizeof(abort)) != 0)
			perror("NET_FILTER_ABORT");
		else
			printf("aborted %" B_PRId32 " connection(s)\n", abort.count);
		fflush(stdout);
	}

	static uint8 buffer[sizeof(net_filter_dns) + NET_FILTER_DNS_MAX];
	while (true) {
		if (stallAfter == 0) {
			printf("stalled\n");
			fflush(stdout);
			while (true)
				sleep(1000);
		}
		if (stallAfter > 0)
			stallAfter--;
		int32 code;
		ssize_t size = read_port(port, &code, buffer, sizeof(buffer));
		if (size < 0) {
			fprintf(stderr, "read_port: %s\n", strerror(size));
			return 1;
		}
		if (code == NET_FILTER_DNS_CODE && size >= (ssize_t)sizeof(net_filter_dns)) {
			const net_filter_dns& dns = *(const net_filter_dns*)buffer;
			if (sizeof(net_filter_dns) + dns.length > (size_t)size)
				continue;
			const uint8* payload = buffer + sizeof(net_filter_dns);
			std::string names;
			std::string name;
			std::vector<ps::IpKey> addresses;
			if (dns.direction == NET_FILTER_INCOMING
				&& ps::DnsReader::ParseResponse(payload, dns.length, name, addresses)) {
				names = " " + name + " ->";
				for (const ps::IpKey& a : addresses)
					names += " " + a.ToString();
			}
			printf("dns %s team %" B_PRId32 " %s <-> %s id 0x%02x%02x%s\n",
				dns.direction == NET_FILTER_OUTGOING ? "query" : "answer", dns.team,
				format_address(dns.local).c_str(), format_address(dns.remote).c_str(),
				dns.length > 1 ? payload[0] : 0, dns.length > 1 ? payload[1] : 0,
				names.c_str());
			fflush(stdout);
			continue;
		}
		if (code != NET_FILTER_REQUEST_CODE || size != sizeof(net_filter_request))
			continue;
		const net_filter_request& request = *(const net_filter_request*)buffer;

		team_info info;
		std::string args = "?";
		if (get_team_info(request.team, &info) == B_OK)
			args = info.args;

		bool deny = false;
		for (const sockaddr_storage& pattern : denied)
			deny |= matches(pattern, request.remote);
		for (const std::string& name : deniedTeams)
			deny |= args.find(name) != std::string::npos;

		printf("#%" B_PRIu32 " %s %s team %" B_PRId32 " (%s) %s -> %s: %s\n",
			request.id,
			request.direction == NET_FILTER_OUTGOING ? "out" : "in",
			request.protocol == IPPROTO_TCP ? "tcp" : "udp", request.team,
			args.c_str(), format_address(request.local).c_str(),
			format_address(request.remote).c_str(),
			neverAnswer ? "(no answer)" : deny ? "deny" : "allow");
		fflush(stdout);

		if (neverAnswer)
			continue;
		if (delay > 0)
			sleep(delay);

		net_filter_verdict verdict = { request.id,
			deny ? NET_FILTER_DENY : NET_FILTER_ALLOW };
		if (ioctl(fd, NET_FILTER_VERDICT, &verdict, sizeof(verdict)) != 0)
			perror("NET_FILTER_VERDICT");
	}
}
