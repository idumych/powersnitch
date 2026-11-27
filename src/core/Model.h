// Rules, connections, settings and the stored state (config.json).
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <unordered_set>
#include <vector>

#include "Address.h"
#include "Json.h"

namespace ps {

// Seconds since the epoch (UTC).
typedef int64_t Time;
std::string TimeToIso(Time t);
bool TimeFromIso(const std::string& text, Time& out);

// User-visible text goes through this; the app sets it to its catalog
// (B_TRANSLATE). Placeholders are {0}, {1}.
extern std::function<std::string(const char*)> Translate;
std::string Tr(const char* text);
// marks a text for the catalog where it is translated later (Tr(variable))
#define PS_MARK(text) text
std::string TrF(const char* text, const std::string& a0,
	const std::string& a1 = "");

enum class RuleAction { Allow, Deny };
enum class Direction { Outgoing, Incoming };
enum class Proto { Any, Tcp, Udp };
// The remote end of a rule. The ranking (how specific a rule is) comes from
// RuleSet::Specificity; new values go at the end, the editor uses the order.
enum class RemoteKind { Any, LocalNet, Addresses, Domains, Hosts, DnsServers };
enum class LifetimeKind { Forever, UntilQuit, UntilRestart, Timed };
// Alert mode, or silently allow/deny everything without a rule.
enum class OperationMode { Alert, SilentAllow, SilentDeny };

std::string NewId();

struct Rule {
	std::string id = NewId();
	bool enabled = true;
	RuleAction action = RuleAction::Allow;
	// Full path of the executable, only a file name ("curl"), a pattern with *
	// (any part of one folder or file name), a component ("@..."), or empty
	// for every process. Paths compare case-sensitively, as on BFS.
	std::string process;
	Direction direction = Direction::Outgoing;
	RemoteKind remote = RemoteKind::Any;
	// host names, domains or address ranges, depending on remote
	std::vector<std::string> targets;
	// for incoming connections the local port
	std::string ports;
	Proto protocol = Proto::Any;
	bool highPriority = false;
	LifetimeKind lifetime = LifetimeKind::Forever;
	std::optional<Time> expires;
	int32_t quitTeam = 0;
	std::string bootId;
	// only in this profile; empty optional = in all
	std::optional<std::string> profile;
	std::string notes;
	Time created = 0;
	// factory rule: can be disabled, not deleted
	bool factory = false;

	bool AnyProcess() const { return process.empty(); }
	// Applies to exactly the same connections (process, direction, remote,
	// ports, protocol, profile)? Action, priority, lifetime and notes don't
	// count: such a rule is a duplicate or a contradiction.
	bool SameScope(const Rule& o) const;
	// "Allow outgoing connections to domain example.com, port 443 (TCP)"
	std::string Describe() const;
	std::string DescribeLifetime() const;
	// "Any process", a component's title, or the file name
	std::string ProcessName() const;

	Json ToJson() const;
	static bool FromJson(const Json& json, Rule& out);
};

std::string NameOf(const std::string& path);

// A connection attempt as the rules see it.
struct Connection {
	std::string processPath;
	int32_t team = 0;
	Direction direction = Direction::Outgoing;
	Proto protocol = Proto::Tcp;
	IpKey remote;
	// remote port (outgoing) or local port (incoming)
	uint16_t port = 0;
	// names from observed DNS answers, newest first; empty if unknown
	std::vector<std::string> hostnames;

	std::string ProcessName() const;
	std::string Host() const
	{
		return hostnames.empty() ? remote.ToString() : hostnames[0];
	}
};

// Network → profile. networkId stays the same while it is the same network
// (on Haiku: the gateway's hardware address, or the Wi-Fi network's BSSID).
struct NetworkProfile {
	std::string networkId;
	std::string name;
	std::optional<std::string> profile;	// empty = "No profile"
	bool noSwitch = false;	// never switch automatically in this network
};

struct Settings {
	OperationMode mode = OperationMode::Alert;
	bool filterEnabled = true;
	bool monitorIncoming = true;
	std::optional<std::string> activeProfile;
	std::vector<std::string> profiles;
	// Profile per network; the order is the precedence when several are
	// connected at once (a changed binding keeps its place).
	std::vector<NetworkProfile> networkProfiles;
	bool switchOnUnknownNetwork = false;
	std::optional<std::string> unknownNetworkProfile;
	// the networks that decided the last network change, and those that only
	// came along afterwards (VPN, second adapter): see NetworkProfiles
	std::vector<std::string> networkPlace;
	std::vector<std::string> networkExtras;
	bool blocklistAutoUpdate = true;
	bool groupLists = true;
	bool factoryRulesCreated = false;
	int factoryRulesVersion = 0;
	bool firstRunDone = false;

	bool HasProfile(const std::string& name) const;
};

Json SettingsToJson(const Settings& settings);
Settings SettingsFromJson(const Json& json);

struct Blocklist {
	std::string id = NewId().substr(0, 12);
	std::string name;
	std::string url;
	bool enabled = true;
	std::optional<Time> updated;
	int count = 0;
	// lower case; an entry also blocks all its subdomains. Shared and never
	// changed in place (replaced as a whole), so rule sets copy it for free.
	typedef std::unordered_set<std::string> DomainSet;
	std::shared_ptr<const DomainSet> domains = std::make_shared<DomainSet>();
};

// Everything that is stored: settings, rules, blocklists (each list's
// entries in a file of its own, blocklists/<id>.txt).
class Store {
public:
	Settings settings;
	std::vector<Rule> rules;
	std::vector<Blocklist> blocklists;

	// Directory of config.json; set before Load/Save.
	std::string directory;

	// Reads config.json and the blocklists from directory (which it
	// remembers). An unreadable config.json is kept as
	// config.json.broken-<time> and the store starts empty; then it returns
	// false and *error says why.
	bool Load(const std::string& directory, std::string* error = NULL);

	// The current state as text, taken under the caller's lock, and written
	// later without it. An older snapshot never overwrites a newer one.
	struct Snapshot {
		std::string json;
		long version;
	};
	Snapshot TakeSnapshot();
	bool Write(const Snapshot& snapshot, std::string* error = NULL);
	bool Save(std::string* error = NULL) { return Write(TakeSnapshot(), error); }

	bool SaveBlocklist(const Blocklist& list);
	void DeleteBlocklistFile(const Blocklist& list);

	Json ToJson() const;
	void FromJson(const Json& json);

private:
	std::string _ListPath(const std::string& id) const;

	std::mutex fFileLock;
	long fNextVersion = 0;
	long fWrittenVersion = 0;
};

// Components: groups of system programs that a single rule names, recognised
// by their exact path in the read-only system package tree (so no program
// can pass itself off as one by its file name).
namespace Components {
	extern const char* const kPackageUpdates;	// pkgman, HaikuDepot, SoftwareUpdater

	bool IsComponent(const std::string& process);
	// the component a program (full path) belongs to, else ""
	std::string Of(const std::string& path);
	std::string Title(const std::string& component);
}

// Factory rules: without them name resolution, DHCP and system updates
// would stop as soon as the filter runs.
namespace FactoryRules {
	extern const int kVersion;
	std::vector<Rule> Create();
	// Creates them on first start (or after a factory reset) and brings older
	// versions up to kVersion, keeping whether the user disabled one.
	void Ensure(Store& store);
}

}	// namespace ps
