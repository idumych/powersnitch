// The kernel's connection filter: registers the server's port, reads
// requests and DNS copies on a thread of its own, and sends verdicts.
#pragma once

#include <OS.h>

#include <functional>
#include <vector>

#include "kernel/net_filter.h"

class KernelFilter {
public:
	typedef std::function<void(const net_filter_request&)> RequestHandler;
	typedef std::function<void(const net_filter_dns&, const uint8* data)> DnsHandler;

	KernelFilter();
	~KernelFilter();

	// B_OK, or why the filter isn't available (no hook in this kernel:
	// B_BAD_VALUE; another server holds it: B_BUSY).
	status_t Start(RequestHandler onRequest, DnsHandler onDns);
	void Stop();

	status_t Verdict(uint32 id, bool allow);
	status_t Flush();
	// Shuts down established sockets of team (or any, -1) to remote (port 0:
	// any port). Returns how many, or an error.
	int32 Abort(team_id team, const sockaddr_storage& remote);

private:
	static status_t _Reader(void* self);
	void _Read();

	int fSocket;
	port_id fPort;
	thread_id fThread;
	RequestHandler fOnRequest;
	DnsHandler fOnDns;
};
