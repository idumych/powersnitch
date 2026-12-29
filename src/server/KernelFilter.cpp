#include "KernelFilter.h"

#include <stdlib.h>
#include <string.h>

#include "kernel/KernelPrivate.h"


// the most questions kept for their verdict: the engine forgets alerts
// nobody answered without telling, so their questions go when this is full
static const size_t kMaxQuestions = 4096;
// a DNS answer the kernel passes on is at most this long
static const size_t kMaxDnsMessage = 4096;


static status_t
policy(uint32 function, void* buffer = NULL, size_t size = 0)
{
	return _kern_generic_syscall(NET_POLICY_SYSCALLS, function, buffer, size);
}


KernelFilter::KernelFilter()
	:
	fPort(-1),
	fThread(-1)
{
}


KernelFilter::~KernelFilter()
{
	Stop();
}


status_t
KernelFilter::Start(QuestionHandler onQuestion, DnsHandler onDns)
{
	fOnQuestion = onQuestion;
	fOnDns = onDns;
	// room for bursts; with the port full the kernel asks again on the
	// next try (questions) or drops the copy (DNS answers)
	fPort = create_port(256, "PowerSnitch policy");
	if (fPort < 0)
		return fPort;
	status_t status = policy(NET_POLICY_ATTACH, &fPort, sizeof(fPort));
	if (status != B_OK) {
		delete_port(fPort);
		fPort = -1;
		return status;
	}
	fThread = spawn_thread(_Reader, "policy reader", B_DISPLAY_PRIORITY, this);
	if (fThread < 0)
		return fThread;
	return resume_thread(fThread);
}


void
KernelFilter::Stop()
{
	if (fPort < 0)
		return;
	// everything is allowed again, as without a firewall
	policy(NET_POLICY_DETACH);
	// wakes the reader
	delete_port(fPort);
	fPort = -1;
	if (fThread >= 0) {
		status_t result;
		wait_for_thread(fThread, &result);
		fThread = -1;
	}
}


status_t
KernelFilter::Verdict(uint32 serial, bool allow, uint32 seconds)
{
	net_policy_verdict_info verdict;
	memset(&verdict, 0, sizeof(verdict));
	{
		std::lock_guard<std::mutex> _(fLock);
		auto found = fQuestions.find(serial);
		if (found == fQuestions.end())
			return B_ENTRY_NOT_FOUND;
		verdict.direction = found->second.direction;
		verdict.protocol = found->second.protocol;
		verdict.team = found->second.team;
		verdict.local = found->second.local;
		verdict.peer = found->second.peer;
		fQuestions.erase(found);
	}
	verdict.verdict = allow ? NET_POLICY_VERDICT_ALLOW : NET_POLICY_VERDICT_DENY;
	verdict.seconds = seconds;
	return policy(NET_POLICY_VERDICTS, &verdict, sizeof(verdict));
}


status_t
KernelFilter::Flush()
{
	return policy(NET_POLICY_FLUSH);
}


int32
KernelFilter::Abort(team_id team, const sockaddr_storage& remote)
{
	net_policy_shutdown request;
	memset(&request, 0, sizeof(request));
	request.team = team;
	request.peer = remote;
	status_t status = policy(NET_POLICY_SHUTDOWN, &request, sizeof(request));
	if (status != B_OK)
		return status;
	return request.count;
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
	const size_t size = sizeof(net_policy_dns) + kMaxDnsMessage;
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
		if (code == NET_POLICY_QUESTION
			&& length == (ssize_t)sizeof(net_policy_question)) {
			const net_policy_question& question = *(const net_policy_question*)buffer;
			{
				std::lock_guard<std::mutex> _(fLock);
				if (fQuestions.size() >= kMaxQuestions)
					fQuestions.erase(fQuestions.begin());
				fQuestions[question.serial] = question;
			}
			fOnQuestion(question);
		} else if (code == NET_POLICY_DNS_ANSWER
			&& length > (ssize_t)sizeof(net_policy_dns)) {
			fOnDns(*(const net_policy_dns*)buffer, buffer + sizeof(net_policy_dns),
				length - sizeof(net_policy_dns));
		}
	}
	free(buffer);
}
