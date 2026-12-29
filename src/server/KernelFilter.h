// The kernel's connection policy (network/policy): attaches the server's
// port as the decider, reads questions and DNS answers on a thread of its
// own, and sends verdicts.
#pragma once

#include <OS.h>

#include <functional>
#include <map>
#include <mutex>

#include "kernel/net_policy.h"

class KernelFilter {
public:
	typedef std::function<void(const net_policy_question&)> QuestionHandler;
	typedef std::function<void(const net_policy_dns&, const uint8* data,
		size_t length)> DnsHandler;

	KernelFilter();
	~KernelFilter();

	// B_OK, or why the policy isn't available (no network/policy in this
	// kernel: B_NAME_NOT_FOUND; another decider is attached: B_BUSY).
	status_t Start(QuestionHandler onQuestion, DnsHandler onDns);
	void Stop();

	// Answers the question with this serial; the kernel keeps the answer
	// for seconds (0: until Flush()).
	status_t Verdict(uint32 serial, bool allow, uint32 seconds);
	status_t Flush();
	// Shuts down established sockets of team (or any, -1) to remote (port 0:
	// any port). Returns how many, or an error.
	int32 Abort(team_id team, const sockaddr_storage& remote);

private:
	static status_t _Reader(void* self);
	void _Read();

	port_id fPort;
	thread_id fThread;
	QuestionHandler fOnQuestion;
	DnsHandler fOnDns;

	std::mutex fLock;
	// questions not answered yet: a verdict names what it applies to
	std::map<uint32, net_policy_question> fQuestions;
};
