#include "KernelFilter.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>


KernelFilter::KernelFilter()
	:
	fSocket(-1),
	fPort(-1),
	fThread(-1)
{
}


KernelFilter::~KernelFilter()
{
	Stop();
}


status_t
KernelFilter::Start(RequestHandler onRequest, DnsHandler onDns)
{
	fOnRequest = onRequest;
	fOnDns = onDns;
	fSocket = socket(AF_INET, SOCK_DGRAM, 0);
	if (fSocket < 0)
		return errno;
	// room for bursts; a full port makes the kernel deny (requests) or drop
	// (DNS copies)
	fPort = create_port(256, "PowerSnitch filter");
	if (fPort < 0)
		return fPort;
	if (ioctl(fSocket, NET_FILTER_REGISTER, &fPort, sizeof(fPort)) != 0) {
		status_t error = errno;
		delete_port(fPort);
		fPort = -1;
		close(fSocket);
		fSocket = -1;
		return error;
	}
	fThread = spawn_thread(_Reader, "filter reader", B_DISPLAY_PRIORITY, this);
	if (fThread < 0)
		return fThread;
	return resume_thread(fThread);
}


void
KernelFilter::Stop()
{
	if (fSocket >= 0)
		ioctl(fSocket, NET_FILTER_UNREGISTER, NULL, 0);
	if (fPort >= 0) {
		// wakes the reader, and makes the kernel allow anything still held
		delete_port(fPort);
		fPort = -1;
	}
	if (fThread >= 0) {
		status_t result;
		wait_for_thread(fThread, &result);
		fThread = -1;
	}
	if (fSocket >= 0) {
		close(fSocket);
		fSocket = -1;
	}
}


status_t
KernelFilter::Verdict(uint32 id, bool allow)
{
	net_filter_verdict verdict = { id, allow ? NET_FILTER_ALLOW : NET_FILTER_DENY };
	if (ioctl(fSocket, NET_FILTER_VERDICT, &verdict, sizeof(verdict)) != 0)
		return errno;
	return B_OK;
}


status_t
KernelFilter::Flush()
{
	if (ioctl(fSocket, NET_FILTER_FLUSH, NULL, 0) != 0)
		return errno;
	return B_OK;
}


int32
KernelFilter::Abort(team_id team, const sockaddr_storage& remote)
{
	net_filter_abort abort;
	memset(&abort, 0, sizeof(abort));
	abort.team = team;
	abort.remote = remote;
	if (ioctl(fSocket, NET_FILTER_ABORT, &abort, sizeof(abort)) != 0)
		return errno;
	return abort.count;
}


status_t
KernelFilter::_Reader(void* self)
{
	((KernelFilter*)self)->_Read();
	return B_OK;
}


void
KernelFilter::_Read()
{
	const size_t size = sizeof(net_filter_dns) + NET_FILTER_DNS_MAX;
	uint8* buffer = (uint8*)malloc(size);
	if (buffer == NULL)
		return;
	const port_id port = fPort;
	while (true) {
		int32 code;
		ssize_t length = read_port(port, &code, buffer, size);
		if (length == B_INTERRUPTED)
			continue;
		if (length < 0)
			break;	// the port was deleted: Stop()
		if (code == NET_FILTER_REQUEST_CODE
			&& length == (ssize_t)sizeof(net_filter_request)) {
			fOnRequest(*(const net_filter_request*)buffer);
		} else if (code == NET_FILTER_DNS_CODE
			&& length >= (ssize_t)sizeof(net_filter_dns)) {
			const net_filter_dns* dns = (const net_filter_dns*)buffer;
			if (sizeof(net_filter_dns) + dns->length <= (size_t)length)
				fOnDns(*dns, buffer + sizeof(net_filter_dns));
		}
	}
	free(buffer);
}
