// Rule evaluation, and the rules made from an answer in the alert window.
#pragma once

#include <memory>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

#include "Model.h"

namespace ps {

// The result of the rule search; without a match the mode decides.
struct Decision {
	std::optional<RuleAction> action;
	const Rule* rule = NULL;			// valid while its RuleSet lives
	const Blocklist* blocklist = NULL;	// likewise
	std::string Reason() const;
};

// An immutable, prepared form of all rules, rebuilt on every change. It keeps
// copies of the rules and blocklists it was built from.
class RuleSet {
public:
	// dnsServers: the system's DNS servers for DnsServers rules. Empty
	// optional = never determined (tests): then any address matches; an
	// empty set means "none".
	static std::shared_ptr<const RuleSet> Build(const Store& store,
		const std::string& bootId,
		const std::optional<std::unordered_set<IpKey, IpKeyHash>>& dnsServers
			= std::nullopt);

	Decision Evaluate(const Connection& c, Time now) const;

	// How specific a remote is (higher = more specific).
	static int Specificity(RemoteKind kind);
	// Ranking as in the original: high priority, then the more specific
	// process, the more specific remote, port and protocol; on a tie Deny
	// wins.
	static int Score(const Rule& r, const PortSet& ports);
	static bool DomainMatches(const std::string& host, const std::string& domain);
	// A process with "*": * stands for any part of one folder or file name
	// (never "/").
	static bool GlobMatches(const std::string& pattern, const std::string& text);

private:
	struct Compiled {
		Rule rule;
		PortSet ports;
		std::vector<AddressRange> ranges;
		std::vector<std::string> names;
		bool nameOnly = false;	// process given as a file name only
		bool glob = false;
	};

	bool _Matches(const Compiled& c, const Connection& conn,
		const std::vector<std::string>& hosts, const std::string& remoteText,
		Time now) const;

	std::vector<Compiled> fRules;
	std::vector<Blocklist> fBlocklists;
	std::optional<std::unordered_set<IpKey, IpKeyHash>> fDnsServers;
};

// What a rule from the alert window applies to.
enum class AlertScope { AnyConnection, Port, Host, HostAndPort, Domain,
	DomainAndPort };
// The alert window's lifetimes, order and values as in the original.
enum class AlertLifetime { Once, UntilQuit, UntilRestart, Minutes10, Hours2,
	Day1, Days7, Days30, Forever };

namespace AlertRules {
	std::string Title(AlertLifetime lifetime);
	// The parent domain of a host name (a rough approximation of the public
	// suffix list): cdn.example.co.uk -> example.co.uk.
	std::string DomainOf(const std::string& host);
	// Can the answer become a rule? Not for an unknown process: a rule
	// without a program would apply to every program.
	bool CanRemember(const Connection& c);
	// Temporary folders (with a trailing "/"), set by the app.
	extern std::vector<std::string> tempRoots;
	// the temporary folder holding the file (with "/"), else ""
	std::string TempRootOf(const std::string& path);
	// A process for a rule that also applies to the next copy or version of
	// the program: the first subfolder of a temporary folder and version
	// folders become "*"; the rest of the path and the file name stay exact.
	std::string ProcessPattern(const std::string& path);
	// The rule for an answer in the alert window; nothing for "Once" and for
	// an unknown process (then the answer is for this attempt only).
	std::optional<Rule> Create(const Connection& c, bool allow, AlertScope scope,
		AlertLifetime lifetime, const std::string& bootId,
		const std::optional<std::string>& profile, Time now);
}

}	// namespace ps
