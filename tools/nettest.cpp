/*
 * nettest — socket calls for testing the connection filter. Prints one line
 * per call with its result (OK or the error).
 *
 *   nettest tcp HOST PORT           blocking connect()
 *   nettest tcpnb HOST PORT         non-blocking connect(), then poll for it
 *   nettest udp HOST PORT [COUNT]   unconnected sendto(), COUNT times
 *   nettest udpc HOST PORT          connect() a datagram socket, then send()
 *   nettest msg HOST PORT           sendmsg() on one datagram socket, first
 *                                   to loopback, then to HOST, with sa_len 0
 *                                   as POSIX programs leave it
 *   nettest listen PORT [COUNT] [6] accept() COUNT connections, on IPv4 (or
 *                                   IPv6 with "6"; Haiku has no dual-stack)
 *   nettest hold HOST PORT          connect, then read until EOF; prints how
 *                                   it ended (for NET_POLICY_SHUTDOWN)
 *   nettest exec HOST PORT PROG [ARG...]
 *                                   connect, then exec PROG in the same team
 * HOST is a numeric IPv4 or IPv6 address.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>


static socklen_t
make_address(const char* host, int port, sockaddr_storage& out)
{
	memset(&out, 0, sizeof(out));
	sockaddr_in* in4 = (sockaddr_in*)&out;
	sockaddr_in6* in6 = (sockaddr_in6*)&out;
	if (inet_pton(AF_INET, host, &in4->sin_addr) == 1) {
		in4->sin_len = sizeof(*in4);
		in4->sin_family = AF_INET;
		in4->sin_port = htons(port);
		return sizeof(*in4);
	}
	if (inet_pton(AF_INET6, host, &in6->sin6_addr) == 1) {
		in6->sin6_len = sizeof(*in6);
		in6->sin6_family = AF_INET6;
		in6->sin6_port = htons(port);
		return sizeof(*in6);
	}
	fprintf(stderr, "bad address %s\n", host);
	exit(2);
}


static void
report(const char* what, int result)
{
	if (result < 0)
		printf("%s: %s\n", what, strerror(errno));
	else
		printf("%s: OK\n", what);
	fflush(stdout);
}


int
main(int argc, char** argv)
{
	if (argc < 3) {
		fprintf(stderr, "usage: see the header of nettest.cpp\n");
		return 2;
	}
	const char* mode = argv[1];

	if (strcmp(mode, "listen") == 0) {
		int port = atoi(argv[2]);
		int count = argc > 3 ? atoi(argv[3]) : 1;
		const bool ipv6 = argc > 4 && strcmp(argv[4], "6") == 0;
		int fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
		int one = 1;
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		sockaddr_storage address;
		socklen_t length = make_address(ipv6 ? "::" : "0.0.0.0", port, address);
		report("bind", bind(fd, (sockaddr*)&address, length));
		report("listen", listen(fd, 5));
		for (int i = 0; i < count; i++) {
			sockaddr_storage peer;
			socklen_t peerLength = sizeof(peer);
			int client = accept(fd, (sockaddr*)&peer, &peerLength);
			report("accept", client);
			if (client >= 0) {
				write(client, "hello\n", 6);
				close(client);
			}
		}
		return 0;
	}

	if (argc < 4) {
		fprintf(stderr, "usage: see the header of nettest.cpp\n");
		return 2;
	}
	sockaddr_storage address;
	socklen_t length = make_address(argv[2], atoi(argv[3]), address);
	const int family = address.ss_family;

	if (strcmp(mode, "tcp") == 0 || strcmp(mode, "hold") == 0) {
		int fd = socket(family, SOCK_STREAM, 0);
		int result = connect(fd, (sockaddr*)&address, length);
		report("connect", result);
		if (result < 0 || strcmp(mode, "hold") != 0)
			return result < 0;
		char buffer[1024];
		while (true) {
			ssize_t bytes = read(fd, buffer, sizeof(buffer));
			if (bytes > 0)
				continue;
			printf("hold ended: %s\n", bytes == 0 ? "EOF" : strerror(errno));
			return 0;
		}
	}

	if (strcmp(mode, "tcpnb") == 0) {
		int fd = socket(family, SOCK_STREAM, 0);
		fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
		int result = connect(fd, (sockaddr*)&address, length);
		if (result < 0 && errno == EINPROGRESS) {
			pollfd p = { fd, POLLOUT, 0 };
			poll(&p, 1, 10000);
			int error = 0;
			socklen_t errorLength = sizeof(error);
			getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &errorLength);
			errno = error;
			result = error != 0 ? -1 : 0;
		}
		report("connect (non-blocking)", result);
		return result < 0;
	}

	if (strcmp(mode, "udp") == 0) {
		int count = argc > 4 ? atoi(argv[4]) : 1;
		int fd = socket(family, SOCK_DGRAM, 0);
		int failed = 0;
		for (int i = 0; i < count; i++) {
			ssize_t result = sendto(fd, "x", 1, 0, (sockaddr*)&address, length);
			report("sendto", result);
			failed += result < 0;
		}
		return failed != 0;
	}

	if (strcmp(mode, "udpc") == 0) {
		int fd = socket(family, SOCK_DGRAM, 0);
		int result = connect(fd, (sockaddr*)&address, length);
		report("connect (udp)", result);
		if (result == 0)
			report("send", send(fd, "x", 1, 0));
		return result < 0;
	}

	if (strcmp(mode, "exec") == 0 && argc >= 5) {
		int fd = socket(family, SOCK_STREAM, 0);
		report("connect", connect(fd, (sockaddr*)&address, length));
		close(fd);
		execv(argv[4], argv + 4);
		report("exec", -1);
		return 1;
	}

	if (strcmp(mode, "msg") == 0) {
		int fd = socket(family, SOCK_DGRAM, 0);
		sockaddr_storage loopback;
		make_address(family == AF_INET6 ? "::1" : "127.0.0.1", atoi(argv[3]),
			loopback);
		const sockaddr_storage* targets[] = { &loopback, &address };
		const char* names[] = { "sendmsg (loopback)", "sendmsg" };
		int result = 0;
		for (int i = 0; i < 2; i++) {
			sockaddr_storage target = *targets[i];
			target.ss_len = 0;
			iovec vec = { (void*)"x", 1 };
			msghdr message = {};
			message.msg_name = &target;
			message.msg_namelen = length;
			message.msg_iov = &vec;
			message.msg_iovlen = 1;
			result = sendmsg(fd, &message, 0);
			report(names[i], result);
		}
		return result < 0;
	}

	fprintf(stderr, "unknown mode %s\n", mode);
	return 2;
}
