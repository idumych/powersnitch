// The heart of the firewall: decides each connection request from the kernel
// by rules, blocklists and mode, holds unknown ones for the alert window, and
// keeps the history for the Network Monitor. Platform-independent: on Renku
// the server feeds it requests from the connection filter.
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "Dns.h"
#include "Model.h"
#include "RuleSet.h"

namespace ps {

// One request of the kernel's connection filter, with the program resolved.
struct Request {
	uint32_t id = 0;
	int32_t team = 0;
	std::string processPath;	// empty if unknown
	Direction direction = Direction::Outgoing;
	Proto protocol = Proto::Tcp;
	IpKey remote;
	uint16_t remotePort = 0;
	uint16_t localPort = 0;
};

enum class Answer { Allow, Deny, Held };

// An open question: requests wait for the user's decision.
struct PendingAlert {
	int64_t id = 0;
	Connection connection;
	Time created = 0;
	// when the last request joined: the kernel denies each one it holds after
	// kRequestTimeout, so an alert whose last request is older has no one
	// waiting any more
	Time lastRequest = 0;
	std::vector<uint32_t> requests;
};

// A row of the Network Monitor: one program and one remote.
struct ConnectionRecord {
	std::string processPath;
	std::string host;
	IpKey remote;
	uint16_t port = 0;
	Proto protocol = Proto::Tcp;
	Direction direction = Direction::Outgoing;
	Time lastSeen = 0;
	int count = 0;
	// allowed, denied, or empty: waiting for an answer (pending) or - after a
	// rule change - no matching rule any more; the next attempt asks
	std::optional<bool> allowed;
	bool pending = false;
	std::string reason;
	Connection connection;
	int64_t activity = 0;
};

// History for the Network Monitor; one row per program and remote.
class ConnectionLog {
public:
	static const size_t kMax = 4000;

	void Add(const Connection& c, std::optional<bool> allowed,
		const std::string& reason, Time now);
	// After a rule change every row shows how the rules decide now. decide
	// returns nothing when no rule matches. Rows with an open alert stay.
	void Reevaluate(const std::function<std::optional<std::pair<bool, std::string>>(
		const Connection&)>& decide, const std::string& noRule);
	std::vector<ConnectionRecord> Snapshot() const;
	void Clear();
	int64_t Version() const;

private:
	typedef std::tuple<std::string, std::string, uint16_t, Proto, Direction> Key;

	mutable std::mutex fLock;
	std::map<Key, ConnectionRecord> fRecords;
	int64_t fClock = 0;
	int64_t fVersion = 0;
};

class Engine {
public:
	struct Hooks {
		// Answers a held request (called without the engine's lock).
		std::function<void(uint32_t request, bool allow)> answer;
		std::function<bool(int32_t team)> isAlive;
		// After a rule change with the filter on, with the rules before and
		// after: the filter only sees new connections, so the caller cuts
		// established ones that are now denied (and flushes the kernel's
		// cached datagram verdicts). Called without the lock.
		std::function<void(std::shared_ptr<const RuleSet> before,
			std::shared_ptr<const RuleSet> after)> rulesApplied;
		std::function<void()> alertsChanged;
		std::function<void()> rulesChanged;
		// a program asked a DNS server that isn't known as one of the
		// system's: reason to read the list again
		std::function<void()> unknownDnsServer;
	};

	Engine(Store& store, const std::string& bootId,
		std::function<Time()> now = NULL);

	Hooks hooks;
	// The program's own path; it is never filtered.
	std::string selfPath;

	// keep: how long the kernel may keep an Allow or Deny, in seconds; 0
	// until the rules change (hooks.rulesApplied)
	Answer Decide(const Request& request, Time* keep = NULL);
	// The answer from the alert window; with a rule the decision is kept.
	void Resolve(int64_t alertId, bool allow, const std::optional<Rule>& rule);
	// Changes rules or settings under the lock and applies them at once.
	void Mutate(const std::function<void(Store&)>& change);
	template<typename T>
	T Read(const std::function<T(const Store&)>& read)
	{
		std::lock_guard<std::mutex> _(fLock);
		return read(fStore);
	}

	// The system's DNS servers (from the network settings). A server on this
	// computer (127.x, ::1 or one of own) is a local resolver: its queries
	// need a rule of their own, and answers count from any sender as long as
	// they match an allowed, observed query. An empty list keeps the last
	// known state.
	void SetDnsServers(const std::vector<IpKey>& servers,
		const std::vector<IpKey>& own = {});
	// An allowed DNS query left (UDP, to port 53): only answers to observed
	// queries give host names.
	void DnsQuerySent(const IpKey& server, uint16_t localPort,
		const uint8_t* message, size_t length);
	void DnsAnswerReceived(const IpKey& server, uint16_t localPort,
		const uint8_t* message, size_t length);

	// Removes expired rules (at most every five seconds) and alerts nobody
	// answered in time (the kernel has denied what they held).
	void Tick();
	// The filter stops: allow everything held, so nothing hangs.
	void ReleaseAll();

	std::vector<PendingAlert> Alerts() const;
	HostCache& Hosts() { return fHosts; }
	ConnectionLog& History() { return fHistory; }
	const std::string& BootId() const { return fBootId; }

private:
	typedef std::vector<std::pair<uint32_t, bool>> Answers;

	struct Recent {
		bool allow;
		int64_t generation;
		Time expires;
	};

	void _Rebuild();
	void _Reevaluate(Answers& answers);
	void _Finish(PendingAlert& alert, bool allow, const std::string& reason,
		Answers& answers);
	void _RefreshHistory();
	bool _Prune(Time now);
	void _Send(const Answers& answers);
	bool _IsSelf(const std::string& path) const;
	static std::string _QuestionKey(const Connection& c);

	// the kernel's NET_FILTER_TIMEOUT, in seconds
	static const Time kRequestTimeout = 60;
	static const size_t kMaxAlerts = 100;
	static const size_t kMaxRequestsPerAlert = 1024;
	static const size_t kMaxDnsQueries = 4096;

	mutable std::mutex fLock;
	Store& fStore;
	std::string fBootId;
	std::function<Time()> fNow;
	std::shared_ptr<const RuleSet> fRules;
	int64_t fGeneration = 0;
	int64_t fNextAlertId = 0;
	Time fLastPrune = 0;
	std::vector<PendingAlert> fAlerts;
	// one-time answers for the same question, so a program's retries don't
	// raise new alerts at once (30 s TCP, 120 s UDP)
	std::unordered_map<std::string, Recent> fRecent;

	std::mutex fDnsLock;
	std::map<std::tuple<IpKey, uint16_t, uint16_t>, Time> fDnsQueries;
	std::optional<std::unordered_set<IpKey, IpKeyHash>> fDnsServers;
	std::optional<std::unordered_set<IpKey, IpKeyHash>> fDnsAnswerSources;

	HostCache fHosts;
	ConnectionLog fHistory;
};

}	// namespace ps
