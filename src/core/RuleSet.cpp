#include "RuleSet.h"

#include <algorithm>
#include <regex>

namespace ps {

std::string
Decision::Reason() const
{
	if (rule != NULL)
		return rule->Describe();
	if (blocklist != NULL)
		return Tr("Blocklist ") + blocklist->name;
	return "";
}


std::shared_ptr<const RuleSet>
RuleSet::Build(const Store& store, const std::string& bootId,
	const std::optional<std::unordered_set<IpKey, IpKeyHash>>& dnsServers)
{
	auto set = std::make_shared<RuleSet>();
	for (const Rule& r : store.rules) {
		if (!r.enabled)
			continue;
		if (r.profile && r.profile != store.settings.activeProfile)
			continue;
		if (r.lifetime == LifetimeKind::UntilRestart && r.bootId != bootId)
			continue;
		Compiled c;
		if (!PortSet::Parse(r.ports, c.ports))
			continue;
		c.rule = r;
		// "curl" matches anywhere; a component only by its own list
		c.nameOnly = !r.process.empty() && r.process.find('/') == std::string::npos
			&& !Components::IsComponent(r.process);
		c.glob = r.process.find('*') != std::string::npos;
		if (r.remote == RemoteKind::Addresses) {
			for (const std::string& t : r.targets) {
				AddressRange range;
				if (AddressRange::Parse(t, range))
					c.ranges.push_back(range);
			}
		} else if (r.remote == RemoteKind::Hosts || r.remote == RemoteKind::Domains) {
			for (const std::string& t : r.targets) {
				std::string n = NormName(t);
				if (!n.empty())
					c.names.push_back(n);
			}
		}
		set->fRules.push_back(std::move(c));
	}
	for (const Blocklist& b : store.blocklists) {
		if (b.enabled && !b.domains->empty())
			set->fBlocklists.push_back(b);
	}
	set->fDnsServers = dnsServers;
	return set;
}


bool
RuleSet::DomainMatches(const std::string& host, const std::string& domain)
{
	if (host.size() == domain.size())
		return host == domain;
	return host.size() > domain.size()
		&& host[host.size() - domain.size() - 1] == '.'
		&& host.compare(host.size() - domain.size(), domain.size(), domain) == 0;
}


bool
RuleSet::GlobMatches(const std::string& pattern, const std::string& text)
{
	// iterative wildcard match; * never crosses a "/"
	size_t p = 0, t = 0, star = std::string::npos, mark = 0;
	while (t < text.size()) {
		if (p < pattern.size() && pattern[p] == '*') {
			star = p++;
			mark = t;
		} else if (p < pattern.size() && pattern[p] == text[t]) {
			p++;
			t++;
		} else if (star != std::string::npos && text[mark] != '/') {
			p = star + 1;
			t = ++mark;
		} else
			return false;
	}
	while (p < pattern.size() && pattern[p] == '*')
		p++;
	return p == pattern.size();
}


bool
RuleSet::_Matches(const Compiled& c, const Connection& conn,
	const std::vector<std::string>& hosts, const std::string& remoteText,
	Time now) const
{
	const Rule& r = c.rule;
	if (r.direction != conn.direction)
		return false;
	if (r.lifetime == LifetimeKind::Timed && r.expires && *r.expires <= now)
		return false;
	if (r.lifetime == LifetimeKind::UntilQuit && r.quitTeam != conn.team)
		return false;
	if (r.protocol != Proto::Any && r.protocol != conn.protocol)
		return false;
	if (!c.ports.Contains(conn.port))
		return false;
	if (!r.process.empty()) {
		const std::string subject = c.nameOnly ? NameOf(conn.processPath)
			: conn.processPath;
		if (Components::IsComponent(r.process)) {
			if (Components::Of(conn.processPath) != r.process)
				return false;
		} else if (c.glob) {
			// a pattern never matches an unknown process
			if (conn.processPath.empty() || !GlobMatches(r.process, subject))
				return false;
		} else if (subject != r.process)
			return false;
	}
	switch (r.remote) {
		case RemoteKind::Any:
			return true;
		case RemoteKind::LocalNet:
			return AddressRange::IsLocal(conn.remote);
		case RemoteKind::DnsServers:
			return !fDnsServers || fDnsServers->count(conn.remote) > 0;
		case RemoteKind::Addresses:
			for (const AddressRange& a : c.ranges) {
				if (a.Contains(conn.remote))
					return true;
			}
			return false;
		case RemoteKind::Hosts:
			for (const std::string& n : c.names) {
				if (n == remoteText)
					return true;
				for (const std::string& h : hosts) {
					if (h == n)
						return true;
				}
			}
			return false;
		case RemoteKind::Domains:
			for (const std::string& n : c.names) {
				for (const std::string& h : hosts) {
					if (DomainMatches(h, n))
						return true;
				}
			}
			return false;
	}
	return false;
}


int
RuleSet::Specificity(RemoteKind kind)
{
	switch (kind) {
		case RemoteKind::LocalNet: return 1;
		case RemoteKind::Addresses:
		case RemoteKind::DnsServers: return 2;
		case RemoteKind::Domains: return 3;
		case RemoteKind::Hosts: return 4;
		default: return 0;
	}
}


int
RuleSet::Score(const Rule& r, const PortSet& ports)
{
	return (r.highPriority ? 1 << 20 : 0) + (r.AnyProcess() ? 0 : 1 << 16)
		+ (Specificity(r.remote) << 8) + (ports.Any() ? 0 : 1 << 4)
		+ (r.protocol == Proto::Any ? 0 : 1 << 2)
		+ (r.action == RuleAction::Deny ? 1 : 0);
}


static bool
list_contains(const std::unordered_set<std::string>& set, const std::string& host)
{
	// the host and each parent domain (not the top-level domain alone)
	std::string s = host;
	while (true) {
		if (set.count(s) > 0)
			return true;
		size_t dot = s.find('.');
		if (dot == std::string::npos)
			return false;
		s = s.substr(dot + 1);
		if (s.find('.') == std::string::npos)
			return false;
	}
}


Decision
RuleSet::Evaluate(const Connection& conn, Time now) const
{
	std::vector<std::string> hosts;
	for (const std::string& h : conn.hostnames)
		hosts.push_back(ToLower(h));
	const std::string remoteText = conn.remote.ToString();
	const Compiled* best = NULL;
	int bestScore = -1;
	// A blocklist blocks unless a matching allow rule names this remote
	// explicitly (host, domain, address) or has high priority. General allow
	// rules ("any server", "local network") don't override it, else every
	// browser allowed "any connection" would escape all blocklists.
	bool exempt = false;
	for (const Compiled& c : fRules) {
		if (!_Matches(c, conn, hosts, remoteText, now))
			continue;
		// "DNS servers" only counts as a specific remote when they are known
		if (c.rule.action == RuleAction::Allow && (c.rule.highPriority
				|| (c.rule.remote != RemoteKind::Any
					&& c.rule.remote != RemoteKind::LocalNet
					&& !(c.rule.remote == RemoteKind::DnsServers && !fDnsServers))))
			exempt = true;
		const int score = Score(c.rule, c.ports);
		if (score > bestScore) {
			best = &c;
			bestScore = score;
		}
	}

	Decision decision;
	if (conn.direction == Direction::Outgoing && !exempt
		&& !(best != NULL && best->rule.action == RuleAction::Deny)
		&& !hosts.empty()) {
		for (const Blocklist& b : fBlocklists) {
			for (const std::string& h : hosts) {
				if (list_contains(*b.domains, h)) {
					decision.action = RuleAction::Deny;
					decision.blocklist = &b;
					return decision;
				}
			}
		}
	}
	if (best != NULL) {
		decision.action = best->rule.action;
		decision.rule = &best->rule;
	}
	return decision;
}


//	#pragma mark - AlertRules


namespace AlertRules {

std::vector<std::string> tempRoots = {"/boot/system/cache/tmp/", "/tmp/"};


std::string
Title(AlertLifetime lifetime)
{
	switch (lifetime) {
		case AlertLifetime::Once: return Tr("Once");
		case AlertLifetime::UntilQuit: return Tr("Until quit");
		case AlertLifetime::UntilRestart: return Tr("Until restart");
		case AlertLifetime::Minutes10: return Tr("For 10 minutes");
		case AlertLifetime::Hours2: return Tr("For 2 hours");
		case AlertLifetime::Day1: return Tr("For 1 day");
		case AlertLifetime::Days7: return Tr("For 7 days");
		case AlertLifetime::Days30: return Tr("For 30 days");
		default: return Tr("Forever");
	}
}


std::string
DomainOf(const std::string& host)
{
	static const std::unordered_set<std::string> kSecondLevel = {"co", "com",
		"org", "net", "gov", "ac", "edu", "or", "ne"};
	std::vector<std::string> parts = Split(NormName(host), ".");
	if (parts.size() <= 2) {
		std::string joined;
		for (const std::string& p : parts)
			joined += (joined.empty() ? "" : ".") + p;
		return joined;
	}
	size_t take = parts.back().size() == 2
		&& kSecondLevel.count(parts[parts.size() - 2]) ? 3 : 2;
	std::string joined;
	for (size_t i = parts.size() - std::min(take, parts.size()); i < parts.size(); i++)
		joined += (joined.empty() ? "" : ".") + parts[i];
	return joined;
}


bool
CanRemember(const Connection& c)
{
	return !c.processPath.empty();
}


std::string
TempRootOf(const std::string& path)
{
	for (std::string root : tempRoots) {
		if (root.empty())
			continue;
		if (root.back() != '/')
			root += '/';
		// never a whole volume (a misconfigured root such as "/boot/")
		if (std::count(root.begin(), root.end(), '/') < 3 && root != "/tmp/")
			continue;
		if (path.compare(0, root.size(), root) == 0)
			return root;
	}
	return "";
}


std::string
ProcessPattern(const std::string& path)
{
	// Folder names that change with every version: 2.1.325, v1.2, GUIDs and
	// hash folders (806e0a45e6f5).
	static const std::regex kVersionDir(
		"^(v?\\d+(\\.\\d+){1,3}([-+][0-9A-Za-z.]+)?"
		"|\\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\}?"
		"|(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\\d)[0-9a-f]{10,})$");
	if (path.find('*') != std::string::npos || path.find('/') == std::string::npos)
		return path;
	std::string result = path;
	std::string root = TempRootOf(path);
	if (!root.empty()) {
		std::string rest = path.substr(root.size());
		size_t slash = rest.find('/');
		if (slash != std::string::npos && slash > 0)
			result = root + "*" + rest.substr(slash);
	}
	std::vector<std::string> parts;
	size_t start = 0;
	while (true) {
		size_t slash = result.find('/', start);
		parts.push_back(result.substr(start, slash - start));
		if (slash == std::string::npos)
			break;
		start = slash + 1;
	}
	// without the leading empty part and the file name
	for (size_t i = 1; i + 1 < parts.size(); i++) {
		if (parts[i].empty() || parts[i] == "*")
			continue;
		if (std::regex_match(parts[i], kVersionDir))
			parts[i] = "*";
	}
	std::string joined;
	for (size_t i = 0; i < parts.size(); i++)
		joined += (i > 0 ? "/" : "") + parts[i];
	return joined;
}


std::optional<Rule>
Create(const Connection& c, bool allow, AlertScope scope, AlertLifetime lifetime,
	const std::string& bootId, const std::optional<std::string>& profile, Time now)
{
	if (lifetime == AlertLifetime::Once || !CanRemember(c))
		return std::nullopt;
	const bool named = !c.hostnames.empty();
	Rule r;
	r.action = allow ? RuleAction::Allow : RuleAction::Deny;
	r.process = ProcessPattern(c.processPath);
	r.direction = c.direction;
	r.profile = profile;
	r.created = now;
	if (scope == AlertScope::Port || scope == AlertScope::HostAndPort
		|| scope == AlertScope::DomainAndPort) {
		r.ports = std::to_string(c.port);
		r.protocol = c.protocol;
	}
	switch (scope) {
		case AlertScope::Host:
		case AlertScope::HostAndPort:
			r.remote = named ? RemoteKind::Hosts : RemoteKind::Addresses;
			r.targets = {named ? ToLower(c.hostnames[0]) : c.remote.ToString()};
			break;
		case AlertScope::Domain:
		case AlertScope::DomainAndPort:
			if (named) {
				r.remote = RemoteKind::Domains;
				r.targets = {DomainOf(c.hostnames[0])};
			} else {
				r.remote = RemoteKind::Addresses;
				r.targets = {c.remote.ToString()};
			}
			break;
		default:
			break;
	}
	switch (lifetime) {
		case AlertLifetime::UntilQuit:
			r.lifetime = LifetimeKind::UntilQuit;
			r.quitTeam = c.team;
			break;
		case AlertLifetime::UntilRestart:
			r.lifetime = LifetimeKind::UntilRestart;
			r.bootId = bootId;
			break;
		case AlertLifetime::Forever:
			break;
		default:
		{
			r.lifetime = LifetimeKind::Timed;
			const Time minute = 60, hour = 3600, day = 86400;
			Time span = lifetime == AlertLifetime::Minutes10 ? 10 * minute
				: lifetime == AlertLifetime::Hours2 ? 2 * hour
				: lifetime == AlertLifetime::Day1 ? day
				: lifetime == AlertLifetime::Days7 ? 7 * day : 30 * day;
			r.expires = now + span;
		}
	}
	return r;
}

}	// namespace AlertRules

}	// namespace ps
