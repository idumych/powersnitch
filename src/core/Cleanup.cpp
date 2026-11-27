#include "Cleanup.h"

#include <algorithm>

#include "RuleSet.h"

namespace ps {

namespace RuleCleanup {

static bool
same_lifetime(const Rule& a, const Rule& b)
{
	return a.lifetime == b.lifetime && a.expires == b.expires
		&& a.bootId == b.bootId && a.quitTeam == b.quitTeam;
}


static bool
same_ports(const std::string& a, const std::string& b)
{
	PortSet pa, pb;
	if (PortSet::Parse(a, pa) && PortSet::Parse(b, pb))
		return pa.SameAs(pb);
	return Trim(a) == Trim(b);
}


bool
Mergeable(const Rule& a, const Rule& b)
{
	return a.enabled && b.enabled && !a.factory && !b.factory
		&& a.action == b.action && a.direction == b.direction
		&& a.remote == b.remote
		&& (a.remote == RemoteKind::Hosts || a.remote == RemoteKind::Domains
			|| a.remote == RemoteKind::Addresses)
		&& a.process == b.process && a.protocol == b.protocol
		&& a.profile == b.profile && a.highPriority == b.highPriority
		&& same_ports(a.ports, b.ports) && same_lifetime(a, b)
		&& (a.notes == b.notes || a.notes.empty() || b.notes.empty());
}


Rule
Merge(const Rule& a, const Rule& b)
{
	Rule r = a;
	std::set<std::string> seen;
	for (const std::string& t : r.targets)
		seen.insert(NormName(t));
	for (const std::string& t : b.targets) {
		if (seen.insert(NormName(t)).second)
			r.targets.push_back(a.remote == RemoteKind::Addresses ? Trim(t) : NormName(t));
	}
	if (r.notes.empty())
		r.notes = b.notes;
	if (b.created < r.created)
		r.created = b.created;
	return r;
}


static bool
process_covers(const std::string& wide, const std::string& narrow)
{
	if (wide == narrow)
		return true;
	if (wide.empty() || narrow.empty()
		|| (narrow.find('*') != std::string::npos && !Components::IsComponent(wide)))
		return false;
	if (Components::IsComponent(wide))
		return Components::Of(narrow) == wide;
	if (Components::IsComponent(narrow))
		return false;
	const bool nameOnly = wide.find('/') == std::string::npos;
	const std::string subject = nameOnly ? NameOf(narrow) : narrow;
	if (wide.find('*') != std::string::npos)
		return RuleSet::GlobMatches(wide, subject);
	return nameOnly && subject == wide;
}


// Could a rule for o's process apply to the same program as one for n's?
// Generously estimated from the file name: different names exclude each
// other, a pattern in the name only if it doesn't match.
static bool
process_may_overlap(const Rule& o, const Rule& n)
{
	if (o.AnyProcess() || n.AnyProcess() || Components::IsComponent(o.process)
		|| Components::IsComponent(n.process))
		return true;
	const std::string a = NameOf(o.process), b = NameOf(n.process);
	const bool globA = a.find('*') != std::string::npos;
	const bool globB = b.find('*') != std::string::npos;
	if (globA && globB)
		return true;
	if (globA)
		return RuleSet::GlobMatches(a, b);
	if (globB)
		return RuleSet::GlobMatches(b, a);
	return a == b;
}


static bool
remote_covers(const Rule& w, const Rule& n)
{
	if (w.remote == RemoteKind::Any)
		return true;
	auto anyDomain = [&](const std::string& t) {
		for (const std::string& d : w.targets) {
			if (RuleSet::DomainMatches(NormName(t), NormName(d)))
				return true;
		}
		return false;
	};
	if (w.remote != n.remote) {
		if (w.remote != RemoteKind::Domains || n.remote != RemoteKind::Hosts
			|| n.targets.empty())
			return false;
		for (const std::string& h : n.targets) {
			IpKey ip;
			if (IpKey::Parse(NormName(h), ip) || !anyDomain(h))
				return false;
		}
		return true;
	}
	switch (w.remote) {
		case RemoteKind::LocalNet:
		case RemoteKind::DnsServers:
			return true;
		case RemoteKind::Domains:
			for (const std::string& t : n.targets) {
				if (!anyDomain(t))
					return false;
			}
			return true;
		default:
			for (const std::string& t : n.targets) {
				bool found = false;
				for (const std::string& x : w.targets)
					found |= NormName(x) == NormName(t);
				if (!found)
					return false;
			}
			return true;
	}
}


static bool
outlives(const Rule& w, const Rule& n)
{
	switch (w.lifetime) {
		case LifetimeKind::Forever:
			return true;
		case LifetimeKind::Timed:
			return n.lifetime == LifetimeKind::Timed && n.expires && w.expires
				&& *n.expires <= *w.expires;
		case LifetimeKind::UntilRestart:
			return n.lifetime == LifetimeKind::UntilRestart && n.bootId == w.bootId;
		default:
			return n.lifetime == LifetimeKind::UntilQuit && n.quitTeam == w.quitTeam;
	}
}


// Does the rule exempt connections from blocklists? (as in RuleSet::Evaluate;
// "DNS servers" to be safe not)
static bool
exempts(const Rule& r)
{
	return r.action == RuleAction::Allow && (r.highPriority
		|| r.remote == RemoteKind::Addresses || r.remote == RemoteKind::Domains
		|| r.remote == RemoteKind::Hosts);
}


bool
MakesRedundant(const Rule& w, const Rule& n, const std::vector<Rule>& all)
{
	if (&w == &n || w.id == n.id || !w.enabled || !n.enabled || w.factory
		|| n.factory)
		return false;
	if (w.action != n.action || w.direction != n.direction
		|| (w.profile && w.profile != n.profile))
		return false;
	if (w.protocol != Proto::Any && w.protocol != n.protocol)
		return false;
	PortSet wp, np;
	if (!PortSet::Parse(w.ports, wp) || !PortSet::Parse(n.ports, np)
		|| (!wp.Any() && !wp.SameAs(np)))
		return false;
	if (!process_covers(w.process, n.process) || !remote_covers(w, n)
		|| !outlives(w, n))
		return false;
	// n would keep a blocklist away, w would not
	if (exempts(n) && !exempts(w))
		return false;
	const int sw = RuleSet::Score(w, wp), sn = RuleSet::Score(n, np);
	// w beats n everywhere n applies anyway
	if (sw > sn)
		return true;
	for (const Rule& o : all) {
		if (!o.enabled || o.action == n.action || o.direction != n.direction
			|| !process_may_overlap(o, n))
			continue;
		PortSet op;
		if (!PortSet::Parse(o.ports, op))
			continue;
		const int so = RuleSet::Score(o, op);
		if (so > sw && so < sn)
			return false;
	}
	return true;
}


Rule
Absorb(std::vector<Rule>& rules, const Rule& added)
{
	Rule standing;
	auto host = std::find_if(rules.begin(), rules.end(), [&](const Rule& r) {
		return r.id != added.id && Mergeable(r, added);
	});
	if (host != rules.end()) {
		standing = Merge(*host, added);
		*host = standing;
		rules.erase(std::remove_if(rules.begin(), rules.end(),
			[&](const Rule& r) { return r.id == added.id; }), rules.end());
	} else {
		if (std::none_of(rules.begin(), rules.end(),
				[&](const Rule& r) { return r.id == added.id; }))
			rules.push_back(added);
		standing = added;
	}
	const std::vector<Rule> snapshot = rules;
	rules.erase(std::remove_if(rules.begin(), rules.end(), [&](const Rule& n) {
		return MakesRedundant(standing, n, snapshot);
	}), rules.end());
	return standing;
}


CleanupPlan
Plan(const std::vector<Rule>& rules, const std::set<std::string>& vanished)
{
	CleanupPlan plan;
	plan.before = (int)rules.size();
	std::vector<Rule> list = rules;
	for (Rule& r : list) {
		if (r.factory)
			continue;
		std::string p = AlertRules::ProcessPattern(r.process);
		if (p != r.process) {
			r.process = p;
			plan.generalized++;
		}
	}
	const size_t count = list.size();
	list.erase(std::remove_if(list.begin(), list.end(), [&](const Rule& r) {
		return !r.factory && !r.process.empty() && vanished.count(r.process) > 0;
	}), list.end());
	plan.vanished = (int)(count - list.size());

	for (size_t i = 0; i < list.size(); i++) {
		bool redundant = false;
		for (size_t j = 0; j < list.size() && !redundant; j++)
			redundant = j != i && MakesRedundant(list[j], list[i], list);
		if (!redundant)
			continue;
		list.erase(list.begin() + i--);
		plan.redundant++;
	}

	for (size_t i = 0; i < list.size(); i++) {
		Rule a = list[i];
		int joined = 0;
		for (size_t j = i + 1; j < list.size(); j++) {
			if (!Mergeable(a, list[j]))
				continue;
			a = Merge(a, list[j]);
			list.erase(list.begin() + j--);
			joined++;
		}
		if (joined == 0)
			continue;
		list[i] = a;
		plan.mergedFrom += joined + 1;
		plan.mergedInto++;
	}
	plan.rules = list;
	return plan;
}

}	// namespace RuleCleanup

}	// namespace ps
