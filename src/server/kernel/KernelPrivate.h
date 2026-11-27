// Private kernel interfaces the server uses, copied from RenkuOS/Source
// (headers/private/net/net_stat.h, arp_control.h, system/syscalls.h).
// net_filter.h next to this file is a verbatim copy of
// headers/private/net/net_filter.h from the connection filter patch.
#pragma once

#include <OS.h>
#include <netinet/in.h>
#include <sys/socket.h>

typedef struct net_stat {
	int		family;
	int		type;
	int		protocol;
	char	state[B_OS_NAME_LENGTH];
	team_id	owner;
	struct	sockaddr_storage address;
	struct	sockaddr_storage peer;
	size_t	receive_queue_size;
	size_t	send_queue_size;
} net_stat;

#define ARP_SYSCALLS		"network/arp"
#define ARP_GET_ENTRY		2

struct arp_control {
	in_addr_t	address;
	uint8		ethernet_address[6];
	uint32		flags;
	uint32		cookie;
};

extern "C" {
	status_t _kern_get_next_socket_stat(int family, uint32* cookie,
		struct net_stat* stat);
	status_t _kern_generic_syscall(const char* subsystem, uint32 function,
		void* buffer, size_t bufferSize);
}
