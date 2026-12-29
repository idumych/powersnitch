// Tests of PowerSnitch's portable core, ported from SnitchBox's
// tests/SnitchBox.Tests (sections that aren't Windows-specific), with Haiku
// paths. Runs on any POSIX host: make test

#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <set>
#include <thread>

#include "Address.h"
#include "Cleanup.h"
#include "Dns.h"
#include "Engine.h"
#include "Json.h"
#include "LsRules.h"
#include "Model.h"
#include "Profiles.h"
#include "RuleSet.h"
#include "Wire.h"

using namespace ps;

static int sFailed = 0, sCount = 0;
static const std::string kWeb = "/boot/system/apps/WebPositive";
static const Time kNow = 1794657600;	// 2026-11-14 12:00 UTC

static void
Check(bool ok, const std::string& what)
{
	sCount++;
	if (ok)
		return;
	sFailed++;
	printf("FAIL: %s\n", what.c_str());
}


static IpKey
IP(const char* text)
{
	IpKey k;
	if (!IpKey::Parse(text, k))
		abort();
	return k;
}


static Connection
Conn(const std::string& path, const char* ip, uint16_t port,
	const std::string& host = "", Proto proto = Proto::Tcp,
	Direction dir = Direction::Outgoing, int32_t team = 100)
{
	Connection c;
	c.processPath = path;
	c.team = team;
	c.direction = dir;
	c.protocol = proto;
	c.remote = IP(ip);
	c.port = port;
	if (!host.empty())
		c.hostnames = {host};
	return c;
}


static Rule
Mk(RuleAction action, const std::string& process,
	RemoteKind remote = RemoteKind::Any, std::vector<std::string> targets = {},
	const std::string& ports = "", Proto proto = Proto::Any)
{
	Rule r;
	r.action = action;
	r.process = process;
	r.remote = remote;
	r.targets = targets;
	r.ports = ports;
	r.protocol = proto;
	return r;
}


static std::vector<uint8_t>
Name(const std::string& n)
{
	std::vector<uint8_t> l;
	for (const std::string& part : Split(n, ".")) {
		l.push_back((uint8_t)part.size());
		l.insert(l.end(), part.begin(), part.end());
	}
	l.push_back(0);
	return l;
}


static std::vector<uint8_t>
DnsAnswer(const std::string& q,
	const std::vector<std::pair<uint16_t, std::vector<uint8_t>>>& answers)
{
	std::vector<uint8_t> m = {0x12, 0x34, 0x81, 0x80, 0, 1, 0,
		(uint8_t)answers.size(), 0, 0, 0, 0};
	auto name = Name(q);
	m.insert(m.end(), name.begin(), name.end());
	m.insert(m.end(), {0, 1, 0, 1});
	for (const auto& a : answers) {
		m.insert(m.end(), {0xC0, 0x0C, (uint8_t)(a.first >> 8), (uint8_t)a.first,
			0, 1, 0, 0, 0, 60, (uint8_t)(a.second.size() >> 8),
			(uint8_t)a.second.size()});
		m.insert(m.end(), a.second.begin(), a.second.end());
	}
	return m;
}


static std::vector<uint8_t>
DnsQuery(const std::string& q)
{
	std::vector<uint8_t> m = {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0};
	auto name = Name(q);
	m.insert(m.end(), name.begin(), name.end());
	m.insert(m.end(), {0, 1, 0, 1});
	return m;
}


static std::string
MakeTempDir()
{
	char path[] = "/tmp/powersnitch-test-XXXXXX";
	if (mkdtemp(path) == NULL)
		abort();
	return path;
}




static void
TestAddresses()
{
	AddressRange r;
	Check(AddressRange::Parse("10.0.0.0/8", r) && r.Contains(IP("10.255.1.2"))
		&& !r.Contains(IP("11.0.0.1")), "CIDR v4");
	Check(AddressRange::Parse("fe80::/10", r) && r.Contains(IP("fe80::1"))
		&& !r.Contains(IP("2001:db8::1")), "CIDR v6");
	Check(AddressRange::Parse("1.2.3.4-1.2.3.9", r) && r.Contains(IP("1.2.3.9"))
		&& !r.Contains(IP("1.2.3.10")), "range");
	Check(AddressRange::IsLocal(IP("192.168.178.133"))
		&& !AddressRange::IsLocal(IP("8.8.8.8")), "local network");
	Check(IP("93.184.216.34").ToString() == "93.184.216.34", "IpKey v4 text");
	Check(IP("2606:2800:220:1::1").ToString() == "2606:2800:220:1::1", "IpKey v6 text");
	PortSet ps;
	Check(PortSet::Parse("80, 443, 8000-8100", ps) && ps.Contains(443)
		&& ps.Contains(8050) && !ps.Contains(81), "ports");
	PortSet pa, bad;
	Check(PortSet::Parse("", pa) && pa.Any() && pa.Contains(1)
		&& !PortSet::Parse("abc", bad) && !PortSet::Parse("70000", bad), "ports empty/invalid");
	Check(IP("127.0.0.53").IsLoopback() && IP("::1").IsLoopback()
		&& !IP("10.0.0.1").IsLoopback(), "loopback");
}


static void
TestJson()
{
	Json j = Json::Parse("{ // comment\n \"a\": [1, 2,], \"b\": \"x\\u00e4\\n\", /* c */ \"c\": true, }");
	Check(j["a"].Items().size() == 2 && j["b"].AsText() == "x\xc3\xa4\n"
		&& j["c"].AsBool(), "JSON with comments and trailing commas");
	Check(Json::Parse(j.Write(2))["b"].AsText() == "x\xc3\xa4\n", "JSON round trip");
	bool threw = false;
	try {
		Json::Parse("{\"a\": }");
	} catch (const JsonError&) {
		threw = true;
	}
	Check(threw, "broken JSON throws");
	{
		// objects parse in linear time; a repeated key: the first counts
		std::string big = "{";
		for (int i = 0; i < 200000; i++)
			big += "\"k" + std::to_string(i) + "\":1,";
		big += "\"a\":1,\"a\":2}";
		const Json parsed = Json::Parse(big);
		Check(parsed.Members().size() == 200002 && parsed["a"].AsNumber() == 1,
			"big JSON object, repeated key");
	}
	Time t = 0;
	Check(TimeToIso(kNow) == "2026-11-14T12:00:00Z" && TimeFromIso(TimeToIso(kNow), t)
		&& t == kNow && TimeFromIso("2000-02-29T23:59:59Z", t) && t == 951868799,
		"ISO times round trip");
}


static void
TestDns()
{
	auto dns = DnsAnswer("www.Example.com", {{5, Name("cdn.example.net")},
		{1, {93, 184, 216, 34}},
		{28, {0x26, 0x06, 0x28, 0, 2, 0x20, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}}});
	std::string name;
	std::vector<IpKey> addresses;
	Check(DnsReader::ParseResponse(dns.data(), dns.size(), name, addresses)
		&& name == "www.example.com" && addresses.size() == 2
		&& addresses[0].ToString() == "93.184.216.34", "read DNS answer");
	addresses.clear();
	Check(!DnsReader::ParseResponse(dns.data(), 20, name, addresses),
		"truncated DNS answer");
	const uint8_t loop[] = {0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0xC0, 0x0C,
		0, 1, 0, 1};
	Check(!DnsReader::ParseResponse(loop, sizeof(loop), name, addresses),
		"DNS pointer loop");
}


static void
TestRules()
{
	Check(AlertRules::DomainOf("a.b.example.co.uk") == "example.co.uk"
		&& AlertRules::DomainOf("cdn.example.com") == "example.com"
		&& AlertRules::DomainOf("example.com") == "example.com", "derive domain");
	Check(RuleSet::DomainMatches("a.example.com", "example.com")
		&& RuleSet::DomainMatches("example.com", "example.com")
		&& !RuleSet::DomainMatches("badexample.com", "example.com"), "domain comparison");

	Store store;
	store.rules.push_back(Mk(RuleAction::Allow, kWeb));
	store.rules.push_back(Mk(RuleAction::Deny, kWeb, RemoteKind::Domains, {"doubleclick.net"}));
	store.rules.push_back(Mk(RuleAction::Allow, kWeb, RemoteKind::Hosts, {"ok.doubleclick.net"}));
	store.rules.push_back(Mk(RuleAction::Deny, "", RemoteKind::Addresses, {"203.0.113.0/24"}));
	store.rules.push_back(Mk(RuleAction::Allow, "curl", RemoteKind::Any, {}, "443", Proto::Tcp));
	Rule disabled = Mk(RuleAction::Deny, "curl", RemoteKind::Any, {}, "443", Proto::Tcp);
	disabled.enabled = false;
	store.rules.push_back(disabled);
	Rule timed = Mk(RuleAction::Allow, "", RemoteKind::LocalNet);
	timed.lifetime = LifetimeKind::Timed;
	timed.expires = kNow + 300;
	store.rules.push_back(timed);
	auto rs = RuleSet::Build(store, "boot1");
	auto action = [&](const Connection& c, Time t = kNow) {
		return rs->Evaluate(c, t).action;
	};
	Check(action(Conn(kWeb, "1.1.1.1", 443, "www.heise.de")) == RuleAction::Allow,
		"app rule allows");
	Check(action(Conn(kWeb, "1.1.1.2", 443, "ad.doubleclick.net")) == RuleAction::Deny,
		"domain rule beats general rule");
	Check(action(Conn(kWeb, "1.1.1.3", 443, "ok.doubleclick.net")) == RuleAction::Allow,
		"host rule beats domain rule");
	Check(action(Conn(kWeb, "203.0.113.7", 443)) == RuleAction::Allow,
		"process rule beats rule for any process");
	Check(action(Conn("/boot/home/other", "203.0.113.7", 443)) == RuleAction::Deny,
		"address range for any process");
	Check(!action(Conn("/boot/home/other", "8.8.8.8", 443)), "no rule");
	Check(action(Conn("/boot/home/bin/curl", "8.8.8.8", 443)) == RuleAction::Allow,
		"process as file name only");
	// Haiku: BFS names are case-sensitive (SnitchBox on Windows ignores case)
	Check(!action(Conn("/boot/home/bin/CURL", "8.8.8.8", 443)),
		"file name is case-sensitive");
	Check(!action(Conn("/boot/home/bin/curl", "8.8.8.8", 80)), "port doesn't match");
	Check(action(Conn("/boot/home/other", "192.168.1.5", 80)) == RuleAction::Allow,
		"timed rule applies");
	Check(!action(Conn("/boot/home/other", "192.168.1.5", 80), kNow + 360),
		"timed rule expired");

	Store s2;
	s2.rules.push_back(Mk(RuleAction::Allow, kWeb));
	s2.rules.push_back(Mk(RuleAction::Deny, kWeb));
	Check(RuleSet::Build(s2, "b")->Evaluate(Conn(kWeb, "1.1.1.1", 1), kNow).action
		== RuleAction::Deny, "tie: deny wins");
	Rule high = Mk(RuleAction::Allow, "");
	high.highPriority = true;
	s2.rules.push_back(high);
	Check(RuleSet::Build(s2, "b")->Evaluate(Conn(kWeb, "1.1.1.1", 1), kNow).action
		== RuleAction::Allow, "high priority");

	Store s3;
	Rule profiled = Mk(RuleAction::Deny, kWeb);
	profiled.profile = "On the go";
	s3.rules.push_back(profiled);
	Rule restart = Mk(RuleAction::Allow, "/boot/home/x");
	restart.lifetime = LifetimeKind::UntilRestart;
	restart.bootId = "old";
	s3.rules.push_back(restart);
	Check(!RuleSet::Build(s3, "new")->Evaluate(Conn(kWeb, "1.1.1.1", 1), kNow).action,
		"profile rule inactive");
	s3.settings.activeProfile = "On the go";
	Check(RuleSet::Build(s3, "new")->Evaluate(Conn(kWeb, "1.1.1.1", 1), kNow).action
		== RuleAction::Deny, "profile rule active");
	Check(!RuleSet::Build(s3, "new")->Evaluate(Conn("/boot/home/x", "1.1.1.1", 1), kNow).action
		&& RuleSet::Build(s3, "old")->Evaluate(Conn("/boot/home/x", "1.1.1.1", 1), kNow).action
			== RuleAction::Allow, "rule until restart");

	Store s4;
	Blocklist list;
	list.name = "Test";
	list.domains = std::make_shared<Blocklist::DomainSet>(
		Blocklist::DomainSet{"tracker.example", "ads.example.org"});
	s4.blocklists.push_back(list);
	{
		auto rs4 = RuleSet::Build(s4, "b");
		Decision d = rs4->Evaluate(Conn(kWeb, "5.5.5.5", 443, "x.tracker.example"), kNow);
		Check(d.action == RuleAction::Deny && d.blocklist != NULL
			&& d.blocklist->name == "Test", "blocklist blocks subdomain");
		Check(!rs4->Evaluate(Conn(kWeb, "5.5.5.5", 443, "example.org"), kNow).action,
			"blocklist: parent domain free");
	}
	s4.rules.push_back(Mk(RuleAction::Allow, kWeb, RemoteKind::Hosts, {"x.tracker.example"}));
	Check(RuleSet::Build(s4, "b")->Evaluate(Conn(kWeb, "5.5.5.5", 443,
		"x.tracker.example"), kNow).action == RuleAction::Allow,
		"own host rule beats blocklist");

	// blocklists also apply against general allow rules
	{
		Store s;
		s.rules.push_back(Mk(RuleAction::Allow, kWeb));
		s.blocklists.push_back(list);
		Decision d = RuleSet::Build(s, "b")->Evaluate(Conn(kWeb, "5.5.5.5", 443,
			"ads.tracker.example"), kNow);
		Check(d.action == RuleAction::Deny && d.blocklist != NULL,
			"blocklist beats \"allow all\"");
		s.rules.push_back(Mk(RuleAction::Allow, "", RemoteKind::Domains, {"tracker.example"}));
		Check(RuleSet::Build(s, "b")->Evaluate(Conn(kWeb, "5.5.5.5", 443,
			"ads.tracker.example"), kNow).action == RuleAction::Allow,
			"own domain exception beats blocklist");
		Store h;
		Rule hp = Mk(RuleAction::Allow, kWeb);
		hp.highPriority = true;
		h.rules.push_back(hp);
		h.blocklists.push_back(list);
		Check(RuleSet::Build(h, "b")->Evaluate(Conn(kWeb, "5.5.5.5", 443,
			"ads.tracker.example"), kNow).action == RuleAction::Allow,
			"high priority beats blocklist");
	}
	// the DNS factory rule exempts nothing while the DNS servers are unknown
	{
		Store s;
		FactoryRules::Ensure(s);
		s.blocklists.push_back(list);
		Connection c = Conn("/boot/home/app", "9.9.9.9", 53, "dns.tracker.example",
			Proto::Udp);
		std::unordered_set<IpKey, IpKeyHash> servers = {IP("9.9.9.9")};
		Check(RuleSet::Build(s, "b")->Evaluate(c, kNow).blocklist != NULL
			&& RuleSet::Build(s, "b", servers)->Evaluate(c, kNow).action
				== RuleAction::Allow, "DNS factory rule and blocklists");
	}

	// rules from the alert window
	Connection ac = Conn(kWeb, "93.184.216.34", 443, "www.example.com",
		Proto::Tcp, Direction::Outgoing, 4711);
	auto ar = AlertRules::Create(ac, true, AlertScope::DomainAndPort,
		AlertLifetime::Hours2, "b", std::nullopt, kNow);
	Check(ar && ar->remote == RemoteKind::Domains && ar->targets[0] == "example.com"
		&& ar->ports == "443" && ar->protocol == Proto::Tcp
		&& ar->expires == kNow + 7200, "alert: domain+port, 2 hours");
	Check(!AlertRules::Create(ac, false, AlertScope::AnyConnection,
		AlertLifetime::Once, "b", std::nullopt, kNow), "alert: once makes no rule");
	auto aq = AlertRules::Create(ac, false, AlertScope::Host, AlertLifetime::UntilQuit,
		"b", std::nullopt, kNow);
	Check(aq && aq->lifetime == LifetimeKind::UntilQuit && aq->quitTeam == 4711
		&& aq->remote == RemoteKind::Hosts, "alert: until quit");
	Check(AlertRules::Create(Conn(kWeb, "9.9.9.9", 53), true, AlertScope::Domain,
		AlertLifetime::Forever, "b", std::nullopt, kNow)->remote == RemoteKind::Addresses,
		"alert: without a name the address is taken");
	Check(ar->Describe().find("domain example.com") != std::string::npos
		&& ar->Describe().find("port 443") != std::string::npos, "rule description");
	// unknown process: never a rule (it would apply to every program)
	Connection unknown = Conn("", "198.51.100.9", 443, "x.example");
	bool none = !AlertRules::CanRemember(unknown);
	for (int l = 0; l <= (int)AlertLifetime::Forever; l++) {
		for (int sc = 0; sc <= (int)AlertScope::DomainAndPort; sc++) {
			none = none && !AlertRules::Create(unknown, true, (AlertScope)sc,
				(AlertLifetime)l, "b", std::nullopt, kNow);
		}
	}
	Check(none, "unknown process: no rule");

	Rule scopeA = Mk(RuleAction::Allow, "/A/x", RemoteKind::Hosts, {"A.example.com."},
		"443, 80");
	Rule scopeB = Mk(RuleAction::Deny, "/A/x", RemoteKind::Hosts, {"a.example.com"},
		"80,443");
	scopeB.highPriority = true;
	Check(scopeA.SameScope(scopeB), "same scope despite spelling and action");
	Rule other1 = Mk(RuleAction::Allow, "/A/x", RemoteKind::Hosts, {"a.example.com"}, "443");
	Rule other2 = Mk(RuleAction::Allow, "/A/x", RemoteKind::Domains, {"a.example.com"}, "80,443");
	Rule other3 = Mk(RuleAction::Allow, "/A/x", RemoteKind::Hosts, {"a.example.com"}, "80,443");
	other3.profile = "Office";
	Check(!scopeA.SameScope(other1) && !scopeA.SameScope(other2)
		&& !scopeA.SameScope(other3), "other port, remote kind or profile is another scope");
	// components: only by their exact path in the system tree
	Store comp;
	FactoryRules::Ensure(comp);
	auto crs = RuleSet::Build(comp, "b");
	Check(crs->Evaluate(Conn("/boot/system/bin/pkgman", "151.101.1.1", 443), kNow).action
		== RuleAction::Allow
		&& !crs->Evaluate(Conn("/boot/home/Downloads/pkgman", "151.101.1.1", 443), kNow).action,
		"software updates component only at its system location");
}


static void
TestLsRules()
{
	auto ls = LsRules::Parse(R"({ "name": "Demo", "description": "x", "denied-remote-domains": ["Ads.Example.com", "t.co"],
  "rules": [
    { "action": "deny", "process": "any", "remote-domains": ["facebook.com", "fbcdn.net"], "notes": "n" },
    { "action": "allow", "process": "/boot/home/bin/curl", "remote-hosts": "example.com", "ports": "443", "protocol": "tcp", "priority": "high" },
    { "action": "allow", "process": "any", "remote": "local-net", "direction": "incoming", "disabled": true },
    { "action": "ask", "process": "any", "remote": "any" },
    { "action": "deny", "process": "any", "remote-addresses": "10.0.0.0/8, 1.2.3.4" }
  ] })");
	Check(ls.name == "Demo" && ls.denied.count("ads.example.com")
		&& ls.denied.count("t.co") && ls.rules.size() == 4, "read lsrules");
	Check(ls.rules[0].AnyProcess() && ls.rules[0].remote == RemoteKind::Domains
		&& ls.rules[0].targets.size() == 2 && ls.rules[1].highPriority
		&& ls.rules[1].ports == "443" && ls.rules[1].protocol == Proto::Tcp,
		"lsrules fields");
	Check(ls.rules[2].direction == Direction::Incoming && !ls.rules[2].enabled
		&& ls.rules[2].remote == RemoteKind::LocalNet && ls.rules[3].targets.size() == 2,
		"lsrules direction/disabled/addresses");
	auto back = LsRules::Parse(LsRules::Export("Export", ls.rules));
	Check(back.rules.size() == 4 && back.rules[1].process == "/boot/home/bin/curl"
		&& back.rules[3].targets.size() == 2 && back.name == "Export",
		"write and read back lsrules");
	auto hosts = LsRules::Parse("# comment\n0.0.0.0 ads.one.example\n127.0.0.1 localhost\n"
		"||adblock.example^\nplain.example.net # x\n! adblock comment\n0.0.0.0 0.0.0.0\n");
	Check(hosts.denied == std::unordered_set<std::string>{"ads.one.example",
		"adblock.example", "plain.example.net"}, "read text lists");
	auto dnsRule = LsRules::Parse(R"({ "rules": [ { "action": "allow", "process": "any", "remote": "dns-servers", "ports": "53" } ] })").rules;
	Check(dnsRule.size() == 1 && dnsRule[0].remote == RemoteKind::DnsServers
		&& LsRules::Parse(LsRules::Export("x", dnsRule)).rules[0].remote
			== RemoteKind::DnsServers, "lsrules: dns-servers");
}


struct Harness {
	Store store;
	Time clock = kNow;
	std::vector<std::pair<uint32_t, bool>> answered;
	std::set<int32_t> alive;
	int alertEvents = 0;
	std::unique_ptr<Engine> engine;
	uint32_t nextId = 1;

	Harness(bool factory = true)
	{
		store.directory = MakeTempDir();
		if (factory)
			FactoryRules::Ensure(store);
		engine.reset(new Engine(store, "boot", [this] { return clock; }));
		engine->hooks.answer = [this](uint32_t id, bool allow) {
			answered.push_back({id, allow});
		};
		engine->hooks.isAlive = [this](int32_t team) { return alive.count(team) > 0; };
		engine->hooks.alertsChanged = [this] { alertEvents++; };
	}

	Answer Ask(const std::string& path, const char* ip, uint16_t port,
		Proto proto = Proto::Tcp, Direction dir = Direction::Outgoing,
		int32_t team = 100, uint32_t* id = NULL, Time* keep = NULL)
	{
		Request r;
		r.id = nextId++;
		r.team = team;
		r.processPath = path;
		r.direction = dir;
		r.protocol = proto;
		r.remote = IP(ip);
		if (dir == Direction::Outgoing) {
			r.remotePort = port;
			r.localPort = 40000;
		} else {
			r.localPort = port;
			r.remotePort = 40000;
		}
		if (id != NULL)
			*id = r.id;
		return engine->Decide(r, keep);
	}

	bool Answered(uint32_t id, bool allow) const
	{
		return std::find(answered.begin(), answered.end(),
			std::make_pair(id, allow)) != answered.end();
	}

	void Query(const char* server, uint16_t port, const std::string& name)
	{
		auto q = DnsQuery(name);
		engine->DnsQuerySent(IP(server), port, q.data(), q.size());
	}

	void Reply(const char* server, uint16_t port, const std::string& name,
		std::vector<uint8_t> address)
	{
		auto a = DnsAnswer(name, {{1, address}});
		engine->DnsAnswerReceived(IP(server), port, a.data(), a.size());
	}

	std::string Host(const char* ip)
	{
		auto names = engine->Hosts().Lookup(IP(ip));
		return names.empty() ? "" : names[0];
	}
};


static void
TestEngine()
{
	Harness h;
	Engine& e = *h.engine;
	Check(h.store.rules.size() == 5 && h.store.settings.factoryRulesCreated
		&& std::all_of(h.store.rules.begin(), h.store.rules.end(),
			[](const Rule& r) { return r.factory; }), "factory rules");

	// DNS answers count only for an observed query
	h.Reply("192.168.1.1", 55555, "www.example.com", {93, 184, 216, 34});
	Check(h.Host("93.184.216.34").empty(), "unasked DNS answer gives no name");
	Time keep = -1;
	Check(h.Ask("/boot/system/bin/curl", "192.168.1.1", 53, Proto::Udp,
		Direction::Outgoing, 100, NULL, &keep) == Answer::Allow,
		"DNS query passes (factory rule)");
	Check(keep == 0, "... and the kernel keeps a rule's answer until the rules change");
	h.Query("192.168.1.1", 55555, "www.example.com");
	h.Reply("192.168.1.1", 55555, "www.example.com", {93, 184, 216, 34});
	Check(h.Host("93.184.216.34") == "www.example.com", "DNS answer is remembered");

	uint32_t first, second;
	Check(h.Ask(kWeb, "93.184.216.34", 443, Proto::Tcp, Direction::Outgoing, 100, &first)
		== Answer::Held && e.Alerts().size() == 1 && h.alertEvents == 1,
		"unknown connection is held and asked about");
	PendingAlert alert = e.Alerts()[0];
	Check(alert.connection.Host() == "www.example.com"
		&& alert.connection.ProcessName() == "WebPositive"
		&& alert.connection.port == 443, "alert names host, process, port");
	Check(h.Ask(kWeb, "93.184.216.34", 443, Proto::Tcp, Direction::Outgoing, 100, &second)
		== Answer::Held && e.Alerts().size() == 1 && h.alertEvents == 1,
		"a second attempt joins the same alert (same second: no update)");
	h.clock++;
	uint32_t third;
	Check(h.Ask(kWeb, "93.184.216.34", 443, Proto::Tcp, Direction::Outgoing, 100, &third)
		== Answer::Held && e.Alerts()[0].requests.size() == 3 && h.alertEvents == 2,
		"an attempt a second later updates the waiting count");
	auto rule = AlertRules::Create(alert.connection, true, AlertScope::Domain,
		AlertLifetime::Forever, e.BootId(), std::nullopt, h.clock);
	e.Resolve(alert.id, true, rule);
	Check(e.Alerts().empty() && h.Answered(first, true) && h.Answered(second, true)
		&& h.Answered(third, true),
		"allowing answers every held request");
	Check(h.Ask(kWeb, "93.184.216.34", 443) == Answer::Allow, "then the connection passes");
	Check(std::any_of(h.store.rules.begin(), h.store.rules.end(), [](const Rule& r) {
		return r.remote == RemoteKind::Domains && r.targets[0] == "example.com";
	}), "rule stored");
	auto history = e.History().Snapshot();
	Check(std::any_of(history.begin(), history.end(), [](const ConnectionRecord& c) {
		return c.host == "www.example.com" && c.allowed == true;
	}), "history");

	// deny once: the same question is answered from the recent answers for
	// a while (on Windows the held flow had the same 30 s), then asked again
	const std::string spy = "/boot/home/Downloads/spy";
	uint32_t spyId;
	h.answered.clear();
	Check(h.Ask(spy, "198.51.100.9", 80, Proto::Tcp, Direction::Outgoing, 200, &spyId)
		== Answer::Held, "spy is held");
	e.Resolve(e.Alerts()[0].id, false, std::nullopt);
	Check(h.Answered(spyId, false), "deny once answers the request");
	Check(h.Ask(spy, "198.51.100.9", 80, Proto::Tcp, Direction::Outgoing, 200,
		NULL, &keep) == Answer::Deny, "a repeat is denied at once");
	Check(keep == 30, "... and kept by the kernel only for the rest of the 30 s");
	h.clock += 40;
	Check(h.Ask(spy, "198.51.100.9", 80, Proto::Tcp, Direction::Outgoing, 200)
		== Answer::Held, "after the one-time answer expires it asks again");
	e.Mutate([&](Store& s) { s.rules.push_back(Mk(RuleAction::Deny, spy)); });
	Check(e.Alerts().empty(), "a new rule settles the open alert");

	// the Network Monitor follows rule changes at once
	auto spyRow = [&]() {
		for (const ConnectionRecord& c : e.History().Snapshot()) {
			if (c.processPath == spy && c.port == 80)
				return c;
		}
		return ConnectionRecord();
	};
	Check(spyRow().allowed == false && !spyRow().pending, "monitor: denied by rule");
	std::shared_ptr<const RuleSet> before, after;
	e.hooks.rulesApplied = [&](std::shared_ptr<const RuleSet> b,
			std::shared_ptr<const RuleSet> a) {
		before = b;
		after = a;
	};
	Rule spyAllow = Mk(RuleAction::Allow, spy, RemoteKind::Addresses, {"198.51.100.9"});
	e.Mutate([&](Store& s) { s.rules.push_back(spyAllow); });
	Check(spyRow().allowed == true && spyRow().reason == spyAllow.Describe(),
		"monitor shows \"allowed\" at once after a new allow rule");
	Check(before && after
		&& before->Evaluate(spyRow().connection, h.clock).action == RuleAction::Deny
		&& after->Evaluate(spyRow().connection, h.clock).action == RuleAction::Allow,
		"rulesApplied reports the rules before and after");
	e.Mutate([&](Store& s) {
		s.rules.erase(std::remove_if(s.rules.begin(), s.rules.end(),
			[&](const Rule& r) { return r.process == spy; }), s.rules.end());
	});
	Check(!spyRow().allowed && !spyRow().pending, "without a matching rule: \"no rule\"");
	before.reset();
	e.Mutate([](Store& s) { s.settings.filterEnabled = false; });
	Check(!before, "no rulesApplied while the filter is off");
	e.Mutate([](Store& s) { s.settings.filterEnabled = true; });
	e.hooks.rulesApplied = NULL;

	// silent modes and filter off
	const std::string game = "/boot/home/apps/game";
	e.Mutate([](Store& s) { s.settings.mode = OperationMode::SilentDeny; });
	Check(h.Ask(game, "203.0.113.50", 3478, Proto::Udp) == Answer::Deny, "silent: deny");
	e.Mutate([](Store& s) { s.settings.mode = OperationMode::SilentAllow; });
	Check(h.Ask(game, "203.0.113.50", 3478, Proto::Udp) == Answer::Allow, "silent: allow");
	e.Mutate([](Store& s) { s.settings.mode = OperationMode::Alert; });
	uint32_t u1, u2;
	Check(h.Ask(game, "203.0.113.50", 3478, Proto::Udp, Direction::Outgoing, 100, &u1)
		== Answer::Held && h.Ask(game, "203.0.113.50", 3478, Proto::Udp,
			Direction::Outgoing, 100, &u2) == Answer::Held, "UDP is held");
	h.answered.clear();
	e.Mutate([](Store& s) { s.settings.filterEnabled = false; });
	Check(e.Alerts().empty() && h.Answered(u1, true) && h.Answered(u2, true)
		&& h.Ask(game, "203.0.113.50", 3478, Proto::Udp) == Answer::Allow,
		"filter off releases everything");
	e.Mutate([](Store& s) { s.settings.filterEnabled = true; });

	// factory rules, own process, incoming
	Check(h.Ask(game, "192.168.1.1", 53, Proto::Udp) == Answer::Allow, "factory rule DNS");
	Check(h.Ask("/boot/system/apps/SoftwareUpdater", "20.1.2.3", 443) == Answer::Allow,
		"factory rule software updates");
	Check(h.Ask("/boot/home/SoftwareUpdater", "20.1.2.3", 443) == Answer::Held,
		"a SoftwareUpdater elsewhere isn't waved through");
	e.selfPath = "/boot/system/servers/powersnitch_server";
	Check(h.Ask(e.selfPath, "20.1.2.3", 443) == Answer::Allow, "own process");
	Check(h.Ask("/boot/home/bin/server", "8.8.4.4", 445, Proto::Tcp,
		Direction::Incoming) == Answer::Held, "incoming from the internet is asked about");
	for (const PendingAlert& a : e.Alerts()) {
		if (a.connection.direction == Direction::Incoming)
			e.Resolve(a.id, false, std::nullopt);
	}
	Check(h.Ask("/boot/home/bin/server", "8.8.4.4", 445, Proto::Tcp,
		Direction::Incoming) == Answer::Deny, "incoming denied");
	e.Mutate([](Store& s) { s.settings.monitorIncoming = false; });
	Check(h.Ask("/boot/home/bin/server", "8.8.4.5", 446, Proto::Tcp,
		Direction::Incoming) == Answer::Allow, "incoming not monitored: allowed");
	e.Mutate([](Store& s) { s.settings.monitorIncoming = true; });

	// a rule "until quit" goes with the team
	e.ReleaseAll();
	const std::string tool = "/boot/home/apps/tool";
	h.alive.insert(500);
	Check(h.Ask(tool, "198.51.100.77", 443, Proto::Tcp, Direction::Outgoing, 500)
		== Answer::Held, "tool asks");
	PendingAlert ta = e.Alerts()[0];
	e.Resolve(ta.id, true, AlertRules::Create(ta.connection, true,
		AlertScope::AnyConnection, AlertLifetime::UntilQuit, e.BootId(), std::nullopt,
		h.clock));
	Check(h.Ask(tool, "198.51.100.77", 443, Proto::Tcp, Direction::Outgoing, 500)
		== Answer::Allow, "until quit: allowed");
	h.alive.erase(500);
	h.clock += 60;
	Check(h.Ask(tool, "198.51.100.77", 443, Proto::Tcp, Direction::Outgoing, 501)
		== Answer::Held, "after quitting it asks again");
	e.Tick();
	Check(std::none_of(h.store.rules.begin(), h.store.rules.end(), [](const Rule& r) {
		return r.lifetime == LifetimeKind::UntilQuit;
	}), "expired rule removed");

	// saving and loading
	Blocklist bl;
	bl.name = "L";
	bl.url = "https://example.invalid/l";
	bl.domains = std::make_shared<Blocklist::DomainSet>(
		Blocklist::DomainSet{"a.example", "b.example"});
	bl.count = 2;
	e.Mutate([&](Store& s) { s.blocklists.push_back(bl); });
	h.store.SaveBlocklist(bl);
	h.store.Save();
	Store loaded;
	std::string error;
	Check(loaded.Load(h.store.directory, &error) && loaded.rules.size() == h.store.rules.size()
		&& loaded.blocklists.size() == 1 && loaded.blocklists[0].domains->size() == 2
		&& loaded.settings.factoryRulesCreated, "save and load");
	{
		std::ofstream(h.store.directory + "/config.json") << "{ broken";
		Store broken;
		Check(!broken.Load(h.store.directory, &error) && broken.rules.empty()
			&& error.find("config.json.broken-") != std::string::npos,
			"unreadable config: factory state, broken file kept");
	}
}


static void
TestEngineReview()
{
	// allowing an unknown process opens nothing for everyone
	{
		Harness h;
		h.Ask("", "198.51.100.9", 443);
		PendingAlert a = h.engine->Alerts()[0];
		h.engine->Resolve(a.id, true, AlertRules::Create(a.connection, true,
			AlertScope::AnyConnection, AlertLifetime::Forever, "boot", std::nullopt,
			h.clock));
		Check(h.Ask("/boot/system/cache/tmp/malware", "203.0.113.66", 8443)
			== Answer::Held, "allowing an unknown process doesn't open everything");
	}
	// more than 64 requests waiting on one alert: all get the answer
	{
		Harness h;
		std::vector<uint32_t> ids;
		for (int i = 0; i < 70; i++) {
			uint32_t id;
			h.Ask(kWeb, "93.184.216.34", 443, Proto::Tcp, Direction::Outgoing, 100, &id);
			ids.push_back(id);
		}
		h.engine->Resolve(h.engine->Alerts()[0].id, true, std::nullopt);
		Check(std::all_of(ids.begin(), ids.end(),
			[&](uint32_t id) { return h.Answered(id, true); }),
			"over 64 waiting requests: all released");
	}
	// an alert nobody answers closes when the kernel's timeout has passed for
	// its last request; a request joining later keeps it open
	{
		Harness h;
		h.Ask(kWeb, "198.51.100.20", 443);
		h.clock += 40;
		h.Ask(kWeb, "198.51.100.20", 443);
		h.clock += 30;
		h.engine->Tick();
		Check(h.engine->Alerts().size() == 1, "an alert with a recent request stays open");
		h.clock += 31;
		const int events = h.alertEvents;
		h.engine->Tick();
		auto history = h.engine->History().Snapshot();
		Check(h.engine->Alerts().empty() && h.alertEvents > events
			&& std::any_of(history.begin(), history.end(), [](const ConnectionRecord& r) {
				return r.allowed == false && r.reason == "No answer in time - denied";
			}), "an unanswered alert closes after the kernel's timeout, shown as denied");
	}
	// at most 100 open alerts; beyond that, deny without a window
	{
		Harness h;
		for (int i = 0; i < 100; i++) {
			std::string ip = "198.51.100." + std::to_string(i + 1);
			h.Ask("/boot/home/p2p", ip.c_str(), 6881);
		}
		Check(h.engine->Alerts().size() == 100
			&& h.Ask("/boot/home/p2p", "203.0.113.1", 6881) == Answer::Deny,
			"alert flood: capped at 100, then denied");
	}
	// DNS: only answers of the system's DNS servers to observed queries; the
	// factory rule only to those servers
	{
		Harness h;
		Engine& e = *h.engine;
		e.SetDnsServers({IP("192.168.1.1")});
		h.Reply("6.6.6.6", 60000, "update.example.com", {6, 6, 6, 6});
		Check(h.Host("6.6.6.6").empty(), "DNS: unasked answer ignored");
		h.Query("6.6.6.6", 60000, "update.example.com");
		h.Reply("6.6.6.6", 60000, "update.example.com", {6, 6, 6, 6});
		Check(h.Host("6.6.6.6").empty(), "DNS: answer of a foreign DNS server ignored");
		h.Query("192.168.1.1", 60001, "www.example.com");
		h.Reply("192.168.1.1", 60002, "www.example.com", {93, 184, 216, 34});
		Check(h.Host("93.184.216.34").empty(), "DNS: answer to the wrong port ignored");
		h.Reply("192.168.1.1", 60001, "www.example.com", {93, 184, 216, 34});
		Check(h.Host("93.184.216.34") == "www.example.com",
			"DNS: answer of the system's DNS server counts");
		const std::string tool = "/boot/home/Downloads/tool";
		Check(h.Ask(tool, "203.0.113.99", 53) == Answer::Held,
			"DNS factory rule: a foreign server is asked about");
		Check(h.Ask(tool, "192.168.1.1", 53, Proto::Udp) == Answer::Allow,
			"DNS factory rule: the system's DNS server allowed");

		// a local resolver (127.0.0.1 configured): the factory rule opens
		// nothing outside; the resolver needs a rule of its own
		Harness r;
		const std::string resolver = "/boot/home/bin/dnscrypt-proxy";
		r.engine->SetDnsServers({IP("127.0.0.1")});
		Check(r.Ask("/boot/system/cache/tmp/evil", "6.6.6.6", 53, Proto::Udp)
			== Answer::Held, "local resolver: factory rule doesn't open port 53 outside");
		r.Reply("6.6.6.6", 60009, "update.example.com", {6, 6, 6, 6});
		Check(r.Host("6.6.6.6").empty(), "local resolver: unasked answer doesn't count");
		r.engine->Mutate([&](Store& s) {
			s.rules.push_back(Mk(RuleAction::Allow, resolver, RemoteKind::Any, {}, "53"));
		});
		r.Query("9.9.9.9", 60010, "www.example.org");
		r.Reply("9.9.9.9", 60010, "www.example.org", {93, 184, 216, 35});
		Check(r.Host("93.184.216.35") == "www.example.org",
			"local resolver: allowed query gives names");

		Harness lan;
		lan.engine->SetDnsServers({IP("192.168.1.10")}, {IP("192.168.1.10")});
		lan.Query("1.1.1.1", 60011, "www.example.net");
		lan.Reply("1.1.1.1", 60011, "www.example.net", {93, 184, 216, 36});
		Check(lan.Host("93.184.216.36") == "www.example.net",
			"resolver under an own address");

		e.SetDnsServers({});
		Check(h.Ask(tool, "203.0.113.98", 53) == Answer::Held
			&& h.Ask(tool, "192.168.1.1", 53, Proto::Udp) == Answer::Allow,
			"an empty DNS list opens nothing");

		for (int i = 0; i < 5000; i++)
			h.Query("192.168.1.1", (uint16_t)(10000 + i), "flood" + std::to_string(i) + ".example");
		h.Query("192.168.1.1", 60020, "real.example");
		h.Reply("192.168.1.1", 60020, "real.example", {93, 184, 216, 37});
		Check(h.Host("93.184.216.37") == "real.example",
			"a DNS flood doesn't push out the real query");

		int asked = 0;
		e.hooks.unknownDnsServer = [&] { asked++; };
		h.Query("192.168.1.254", 60021, "c.example");
		h.Query("192.168.1.1", 60022, "d.example");
		Check(asked == 1, "an unknown DNS server is reported");
	}
	// concurrent changes and saving: the last state is on disk
	{
		Harness h;
		h.engine->Mutate([](Store& s) {
			for (int i = 0; i < 300; i++) {
				Rule r = Mk(RuleAction::Allow, "x" + std::to_string(i));
				r.notes = std::string(200, 'n');
				s.rules.push_back(r);
			}
		});
		std::vector<std::thread> threads;
		for (int t = 0; t < 8; t++) {
			threads.emplace_back([&h, t] {
				for (int i = t; i < 40; i += 8) {
					if (i % 2 == 0) {
						h.engine->Mutate([i](Store& s) {
							s.rules.push_back(Mk(RuleAction::Allow, "p" + std::to_string(i)));
						});
					} else
						h.engine->Mutate([](Store& s) { s.rules.pop_back(); });
				}
			});
		}
		for (std::thread& t : threads)
			t.join();
		Store loaded;
		loaded.Load(h.store.directory);
		Check(loaded.rules.size() == h.engine->Read<size_t>([](const Store& s) {
			return s.rules.size();
		}), "concurrent saving");
	}
}


static void
TestPatternsAndCleanup()
{
	AlertRules::tempRoots = {"/boot/system/cache/tmp/", "/tmp/"};
	const std::string vsTemp = "/boot/system/cache/tmp/obkz3fue.blc/resources/app/Services/Setup.Service/BackgroundDownload";
	auto tmp = [&](const std::string& folder) {
		std::string s = vsTemp;
		s.replace(s.find("obkz3fue.blc"), 12, folder);
		return s;
	};
	const std::string vsPattern = AlertRules::ProcessPattern(vsTemp);
	Check(vsPattern == "/boot/system/cache/tmp/*/resources/app/Services/Setup.Service/BackgroundDownload",
		"temporary program becomes a pattern: " + vsPattern);
	Check(AlertRules::ProcessPattern("/boot/home/apps/App/app") == "/boot/home/apps/App/app"
		&& AlertRules::ProcessPattern("/boot/system/cache/tmp/setup") == "/boot/system/cache/tmp/setup"
		&& AlertRules::ProcessPattern("/tmp/abc/x") == "/tmp/*/x",
		"only programs in subfolders of temp are generalised");
	Check(AlertRules::ProcessPattern("/boot/home/apps/Claude/claude-code/2.1.325/806e0a45e6f5/claude")
			== "/boot/home/apps/Claude/claude-code/*/*/claude"
		&& AlertRules::ProcessPattern("/boot/home/apps/Discord/v1.0.9163/Discord")
			== "/boot/home/apps/Discord/*/Discord", "version and hash folders become *");
	Check(AlertRules::ProcessPattern("/boot/home/src/dotnet-sdk-10.0.404/dotnet")
			== "/boot/home/src/dotnet-sdk-10.0.404/dotnet"
		&& AlertRules::ProcessPattern("/boot/system/apps/WebPositive") == "/boot/system/apps/WebPositive"
		&& AlertRules::ProcessPattern("/boot/home/Tools/1.2.3") == "/boot/home/Tools/1.2.3",
		"ordinary folders and the file name stay exact");
	{
		Store s;
		s.rules.push_back(Mk(RuleAction::Allow,
			AlertRules::ProcessPattern("/boot/home/apps/Discord/v1.0.9163/Discord")));
		Check(RuleSet::Build(s, "boot")->Evaluate(Conn("/boot/home/apps/Discord/v1.0.9200/Discord",
			"20.1.2.3", 443), kNow).action == RuleAction::Allow, "a rule still applies after an update");
	}
	AlertRules::tempRoots = {"/boot/"};
	Check(AlertRules::ProcessPattern("/boot/apps/x") == "/boot/apps/x",
		"a whole volume never counts as a temporary folder");
	AlertRules::tempRoots = {"/boot/system/cache/tmp/", "/tmp/"};
	Connection vsConn = Conn(vsTemp, "20.1.2.3", 443);
	Check(AlertRules::Create(vsConn, false, AlertScope::AnyConnection,
		AlertLifetime::Forever, "boot", std::nullopt, kNow)->process == vsPattern,
		"the alert window makes the rule with the pattern");

	auto C = [](const std::string& path, const std::string& host = "x.example") {
		return Conn(path, "20.1.2.3", 443, host);
	};
	Store gs;
	gs.rules.push_back(Mk(RuleAction::Deny, vsPattern));
	gs.rules.push_back(Mk(RuleAction::Allow, "Background*", RemoteKind::Hosts, {"ok.example"}));
	auto grs = RuleSet::Build(gs, "boot");
	Check(grs->Evaluate(C(tmp("zz9.abc")), kNow).action == RuleAction::Deny,
		"the pattern matches every new random folder");
	Check(!grs->Evaluate(C("/boot/system/cache/tmp/a/b/resources/app/Services/Setup.Service/BackgroundDownload"), kNow).action
		&& !grs->Evaluate(C("/boot/system/cache/tmp/a/resources/app/Services/Setup.Service/Other"), kNow).action,
		"* stands for exactly one folder name, the rest must match");
	Check(grs->Evaluate(C(tmp("zz9.abc"), "ok.example"), kNow).action == RuleAction::Allow,
		"a file name pattern (Background*) matches anywhere");
	Store star;
	star.rules.push_back(Mk(RuleAction::Deny, "*"));
	Check(!RuleSet::Build(star, "boot")->Evaluate(C(""), kNow).action,
		"a pattern never applies to an unknown process");

	auto hostRule = [](const std::string& host, RuleAction a = RuleAction::Deny,
			const std::string& proc = "/A/bd") {
		return Mk(a, proc, RemoteKind::Hosts, {host});
	};
	std::vector<Rule> absorbed;
	RuleCleanup::Absorb(absorbed, hostRule("a.example"));
	Rule standing = RuleCleanup::Absorb(absorbed, hostRule("B.example."));
	Check(absorbed.size() == 1 && standing.targets
		== std::vector<std::string>{"a.example", "b.example"},
		"a second remote goes into the existing rule");
	RuleCleanup::Absorb(absorbed, hostRule("c.example", RuleAction::Allow));
	RuleCleanup::Absorb(absorbed, Mk(RuleAction::Deny, "/A/bd"));
	Check(absorbed.size() == 3,
		"with an allow rule for the same program in between, the more specific deny rules stay");
	absorbed.erase(std::remove_if(absorbed.begin(), absorbed.end(),
		[](const Rule& r) { return r.action == RuleAction::Allow; }), absorbed.end());
	RuleCleanup::Absorb(absorbed, Mk(RuleAction::Deny, "/A/bd"));
	Check(absorbed.size() == 1 && absorbed[0].remote == RemoteKind::Any,
		"\"deny any connection\" makes host rules and the duplicate redundant");
	std::vector<Rule> tl = {hostRule("a.example")};
	Rule timed = Mk(RuleAction::Deny, "/A/bd");
	timed.lifetime = LifetimeKind::Timed;
	timed.expires = kNow + 86400;
	RuleCleanup::Absorb(tl, timed);
	Check(tl.size() == 2, "a timed rule doesn't replace a permanent one");
	std::vector<Rule> bl = {hostRule("ads.example", RuleAction::Allow)};
	RuleCleanup::Absorb(bl, Mk(RuleAction::Allow, "/A/bd"));
	Check(bl.size() == 2,
		"allowing a host (exempts it from blocklists) stays next to \"allow any connection\"");

	// the user's case: an installer from changing temporary folders, a rule
	// per alert
	std::vector<Rule> mess;
	for (const char* f : {"obkz3fue.blc", "oow4xwqi.qn1"}) {
		for (const char* h : {"go.example.com", "aka.example", "settings.example.com"})
			mess.push_back(hostRule(h, RuleAction::Deny, tmp(f)));
	}
	mess.push_back(Mk(RuleAction::Deny, tmp("yebzrttz.n44")));
	mess.push_back(Mk(RuleAction::Deny, tmp("vfp5enaw.jsr")));
	Rule t30 = Mk(RuleAction::Deny, tmp("xd5yyjpi.2s4"));
	t30.lifetime = LifetimeKind::Timed;
	t30.expires = kNow + 30 * 86400;
	mess.push_back(t30);
	const std::string inst = "/boot/home/apps/Installer/resources/app/Services/Setup.Service/BackgroundDownload";
	for (const char* h : {"settings.example.com", "go.example.com", "aka.example"})
		mess.push_back(hostRule(h, RuleAction::Deny, inst));
	mess.push_back(Mk(RuleAction::Allow, "/boot/home/Gone/old"));
	Rule f1 = Mk(RuleAction::Allow, "net_server");
	f1.factory = true;
	mess.push_back(f1);
	Rule f2 = f1;
	f2.id = NewId();
	mess.push_back(f2);
	CleanupPlan plan = RuleCleanup::Plan(mess, {"/boot/home/Gone/old"});
	int tempCount = 0, instCount = 0, factoryCount = 0;
	const Rule* tempRule = NULL;
	const Rule* instRule = NULL;
	for (const Rule& r : plan.rules) {
		if (r.process == vsPattern) {
			tempCount++;
			tempRule = &r;
		}
		if (r.process == inst) {
			instCount++;
			instRule = &r;
		}
		factoryCount += r.factory;
	}
	char summary[200];
	snprintf(summary, sizeof(summary), "%d -> %zu (generalised %d, gone %d, redundant %d, merged %d->%d)",
		plan.before, plan.rules.size(), plan.generalized, plan.vanished, plan.redundant,
		plan.mergedFrom, plan.mergedInto);
	Check(plan.before == 15 && plan.rules.size() == 4 && plan.generalized == 9
		&& plan.vanished == 1 && plan.redundant == 8 && plan.mergedFrom == 3
		&& plan.mergedInto == 1, std::string("cleanup in the user's case: ") + summary);
	Check(tempCount == 1 && tempRule->remote == RemoteKind::Any
		&& tempRule->lifetime == LifetimeKind::Forever,
		"left for the temporary copies: one rule \"deny any connection, forever\"");
	Check(instCount == 1 && instRule->targets.size() == 3 && factoryCount == 2,
		"three host rules become one, factory rules untouched");
	Check(mess[0].process == tmp("obkz3fue.blc") && mess.size() == 15,
		"the plan doesn't change its input");
	Store beforeStore, afterStore;
	beforeStore.rules = mess;
	afterStore.rules = plan.rules;
	auto beforeSet = RuleSet::Build(beforeStore, "boot");
	auto afterSet = RuleSet::Build(afterStore, "boot");
	bool same = true;
	for (const Connection& c : {C(inst, "aka.example"), C(inst, "go.example.com"),
			C(inst, "example.org"), C(tmp("obkz3fue.blc"), "aka.example"),
			C(tmp("vfp5enaw.jsr"), "example.org")}) {
		same = same && beforeSet->Evaluate(c, kNow).action
			== afterSet->Evaluate(c, kNow).action;
	}
	Check(same, "cleaned rules decide as before");
	Check(RuleCleanup::Plan(plan.rules, {}).Empty(), "a second cleanup finds nothing");

	// two alerts (scope host) for the same program make one rule with both
	{
		Harness h(false);
		h.engine->Hosts().Add("a.example", {IP("198.51.100.1")});
		h.engine->Hosts().Add("b.example", {IP("198.51.100.2")});
		h.Ask("/A/bd", "198.51.100.1", 443, Proto::Tcp, Direction::Outgoing, 900);
		h.Ask("/A/bd", "198.51.100.2", 443, Proto::Tcp, Direction::Outgoing, 900);
		for (const PendingAlert& a : h.engine->Alerts()) {
			h.engine->Resolve(a.id, false, AlertRules::Create(a.connection, false,
				AlertScope::Host, AlertLifetime::Forever, "boot", std::nullopt, h.clock));
		}
		Check(h.store.rules.size() == 1 && h.store.rules[0].targets.size() == 2
			&& h.engine->Alerts().empty(),
			"two alerts (host) make one rule with two hosts");
	}
}


//	#pragma mark - profiles


static ConnectedNetwork
Net(const std::string& id, const std::string& name = "x")
{
	return ConnectedNetwork{id, name, true};
}


static NetworkProfile
Bind(const std::string& id, const std::string& name,
	std::optional<std::string> profile, bool noSwitch = false)
{
	return NetworkProfile{id, name, profile, noSwitch};
}


static Settings
WithProfiles(std::vector<std::string> profiles,
	std::optional<std::string> unknown = std::nullopt)
{
	Settings s;
	s.profiles = profiles;
	if (unknown) {
		s.switchOnUnknownNetwork = true;
		s.unknownNetworkProfile = unknown;
	}
	return s;
}


typedef std::vector<std::string> Ids;


// As the watcher does: observe, take the state, determine the profile on a
// change.
static bool
See(Settings& s, bool placeGone, Ids ids)
{
	std::vector<ConnectedNetwork> nets;
	for (const std::string& id : ids)
		nets.push_back(Net(id, id));
	auto seen = NetworkProfiles::Observe(nets, s, placeGone);
	if (!seen)
		return false;
	s.networkPlace = seen->place;
	s.networkExtras = seen->extras;
	if (!seen->changed)
		return false;
	ProfileChoice c = NetworkProfiles::Choose(nets, s);
	if (c.doSwitch)
		s.activeProfile = c.profile;
	return true;
}


static ProfileChoice
Pc(bool doSwitch, std::optional<std::string> profile, const std::string& network)
{
	return ProfileChoice{doSwitch, profile, network};
}


static void
TestProfiles()
{
	using NP = std::vector<ConnectedNetwork>;
	namespace N = NetworkProfiles;
	const std::optional<std::string> none;
	{
		Settings s = WithProfiles({"Home", "On the go"});
		s.networkProfiles.push_back(Bind("{A}", "FRITZ!Box", "Home"));
		s.networkProfiles.push_back(Bind("{B}", "Office", none));
		Check(N::Choose({Net("{a}", "FRITZ!Box")}, s) == Pc(true, "Home", "FRITZ!Box"),
			"a bound network (any case) switches to its profile");
		Check(N::Choose({Net("{B}", "Office")}, s) == Pc(true, none, "Office"),
			"binding \"No profile\"");
		Check(!N::Choose({Net("{C}", "Cafe")}, s).doSwitch && !N::Choose({}, s).doSwitch,
			"unknown network without a profile for others, and no network: no switch");
		s.switchOnUnknownNetwork = true;
		s.unknownNetworkProfile = "On the go";
		Check(N::Choose({Net("{C}", "Cafe")}, s) == Pc(true, "On the go", "Cafe"),
			"unknown network: profile for other networks");
		Check(N::Choose({Net("{C}", "Cafe"), Net("{A}", "FRITZ!Box")}, s).profile == "Home",
			"a binding comes before the profile for other networks");
		s.profiles.erase(s.profiles.begin());
		Check(N::Choose({Net("{A}", "FRITZ!Box")}, s).profile == "On the go",
			"a binding to a deleted profile doesn't count");
		s.networkProfiles.push_back(Bind("{D}", "Hotspot", none, true));
		Check(N::Choose({Net("{D}", "Hotspot")}, s) == Pc(false, none, "Hotspot"),
			"\"don't switch\" also applies when other networks have a profile");
	}
	{
		Settings cb = WithProfiles({"Home", "On the go", "Work"});
		cb.activeProfile = "On the go";
		cb.networkProfiles.push_back(Bind("{A}", "FRITZ!Box", "Home"));
		NP home = {Net("{A}", "FRITZ!Box")};
		Check(!N::ChangeBindings(home, cb, [](Settings& s) {
			s.networkProfiles.push_back(Bind("{H}", "Hotel", "Work"));
		}) && cb.activeProfile == "On the go", "binding another network keeps the hand-picked profile");
		Check(!N::ChangeBindings(home, cb, [](Settings& s) {
			s.switchOnUnknownNetwork = true;
			s.unknownNetworkProfile = "Work";
		}) && cb.activeProfile == "On the go", "changing \"other networks\" keeps it with a bound network too");
		Check(N::ChangeBindings(home, cb, [](Settings& s) { s.networkProfiles[0].profile = "Work"; })
			&& cb.activeProfile == "Work", "a new binding of the connected network switches at once");
		cb.activeProfile = "Home";
		Check(!N::ChangeBindings(home, cb, [](Settings& s) {
			s.networkProfiles[0].noSwitch = true;
			s.networkProfiles[0].profile.reset();
		}) && cb.activeProfile == "Home", "\"don't switch\" doesn't switch to the profile for others");
		Check(N::ChangeBindings(home, cb, [](Settings& s) {
			s.networkProfiles.erase(s.networkProfiles.begin());
		}) && cb.activeProfile == "Work", "\"like other networks\" takes their profile");
	}
	{
		Settings mn = WithProfiles({"Work", "On the go"}, "On the go");
		mn.networkProfiles.push_back(Bind("{LAN}", "company.local", "Work"));
		mn.networkProfiles.push_back(Bind("{GUEST}", "Company-Guest", "On the go"));
		NP docked = {Net("{GUEST}", "Company-Guest"), Net("{LAN}", "company.local")};
		Check(N::Choose(docked, mn) == Pc(true, "Work", "company.local"),
			"with two bound networks the older binding wins");
		N::SetBinding(mn, "{lan}", Bind("{LAN}", "company.local", none));
		Check(mn.networkProfiles[0].networkId == "{LAN}" && mn.networkProfiles.size() == 2
			&& N::Choose(docked, mn) == Pc(true, none, "company.local"),
			"a changed binding keeps its place (its precedence)");
		N::SetBinding(mn, "{GUEST}", Bind("{GUEST}", "Company-Guest", none, true));
		N::SetBinding(mn, "{LAN}", Bind("{LAN}", "company.local", "Work"));
		Check(N::Choose(docked, mn) == Pc(true, "Work", "company.local"),
			"a \"don't switch\" network next to it doesn't count");
		Check(N::Choose({Net("{GUEST}", "Company-Guest"), Net("{CAFE}", "Cafe")}, mn)
			== Pc(true, "On the go", "Cafe"), "... nor next to an unknown network");
		N::SetBinding(mn, "{GUEST}", std::nullopt);
		N::SetBinding(mn, "{NEW}", Bind("{NEW}", "New", "Work"));
		Check(mn.networkProfiles.size() == 2 && mn.networkProfiles[0].networkId == "{LAN}"
			&& mn.networkProfiles[1].networkId == "{NEW}",
			"\"like other networks\" removes the binding, a new one goes to the end");
	}
	{
		Settings ob = WithProfiles({"Home", "On the go", "Work"}, "On the go");
		ob.networkProfiles.push_back(Bind("{H}", "Home net", "Home"));
		Check(See(ob, false, {"{H}"}) && ob.activeProfile == "Home", "first network: determine the profile");
		ob.activeProfile = "Work";
		Check(!See(ob, false, {"{H}", "{VPN}"}) && !See(ob, false, {"{VPN}"}) && !See(ob, false, {})
			&& !See(ob, false, {"{H}", "{VPN}"}) && ob.activeProfile == "Work",
			"VPN comes along, Wi-Fi drops briefly and returns: the hand-picked profile stays");
		Check(See(ob, true, {"{VPN}"}) && ob.activeProfile == "On the go",
			"home net missing for longer: the profile for what is still connected");
		Check(See(ob, false, {"{H}", "{VPN}"}) && ob.activeProfile == "Home", "back home: Home again");
	}
	{
		Settings cf = WithProfiles({"On the go", "Work"}, "On the go");
		Check(See(cf, false, {"{CAFE}"}) && cf.activeProfile == "On the go", "unknown network");
		cf.activeProfile = "Work";
		Check(!See(cf, false, {"{CAFE}", "{VPN}"}) && !See(cf, false, {"{VPN}"})
			&& cf.activeProfile == "Work", "in the cafe: VPN along, Wi-Fi briefly gone - no change");
		Check(See(cf, false, {"{HOTEL}", "{VPN}"}) && cf.activeProfile == "On the go",
			"a new unknown network while the VPN keeps running: change");
		cf.networkProfiles.push_back(Bind("{WORKVPN}", "Company VPN", "Work"));
		Check(See(cf, false, {"{HOTEL}", "{VPN}", "{WORKVPN}"}) && cf.activeProfile == "Work",
			"a newly connected bound network switches at once");
		Check(!See(cf, false, {"{HOTEL}", "{VPN}"}) && cf.activeProfile == "Work"
			&& See(cf, true, {"{HOTEL}", "{VPN}"}) && cf.activeProfile == "On the go",
			"when it disconnects, the hotel's profile applies after the grace period");
		cf.networkProfiles.push_back(Bind("{VPN}", "VPN", none, true));
		auto o1 = N::Observe({Net("{VPN}")}, cf, false);
		auto o2 = N::Observe({}, cf, true);
		auto o3 = N::Observe({Net("{VPN}")}, cf, true);
		Check(!o1 && !o2 && o3 && !o3->changed && o3->place.empty(),
			"only \"don't switch\" networks or none: never a change (for long: the place is forgotten)");
	}
	{
		Settings ns = WithProfiles({"Work", "Home"});
		ns.networkProfiles.push_back(Bind("{LAN}", "Office", "Work"));
		ns.networkProfiles.push_back(Bind("{H}", "Home net", none, true));
		See(ns, false, {"{LAN}"});
		Check(!N::PlaceConnected({Net("{H}")}, ns) && N::PlaceConnected({}, ns),
			"only the home net (no switch) connected: the place is missing; no network: doesn't count");
		Check(!See(ns, false, {"{H}"}) && ns.networkPlace == Ids{"{lan}"},
			"briefly only such a network: the place stays");
		Check(!See(ns, true, {"{H}"}) && ns.networkPlace.empty() && ns.activeProfile == "Work",
			"for longer: the place is forgotten without switching");
		ns.activeProfile = "Home";
		Check(See(ns, false, {"{LAN}"}) && ns.activeProfile == "Work", "back in the office: Work again");
	}
	{
		Settings pad = WithProfiles({"Home", "On the go", "Strict"}, "On the go");
		pad.networkProfiles.push_back(Bind("{H}", "Home net", "Home"));
		See(pad, false, {"{H}"});
		See(pad, false, {"{H}", "{VETH}"});
		Check(See(pad, true, {"{VETH}"}) && pad.activeProfile == "On the go"
			&& pad.networkPlace.empty() && pad.networkExtras == Ids{"{veth}"},
			"home net gone for long, only the adapter stays: profile for others, empty place");
		Check(See(pad, false, {"{CAFE}", "{VETH}"}) && pad.networkPlace == Ids{"{cafe}"},
			"in the cafe the cafe is the place, not the adapter");
		pad.activeProfile = "Strict";
		Check(!See(pad, false, {"{CAFE}"}) && pad.activeProfile == "Strict", "adapter gone: no change");
		Check(See(pad, false, {"{HOTEL}", "{VETH}"}) && pad.activeProfile == "On the go",
			"next day in the hotel: change");
		Settings tsv = WithProfiles({"Home", "On the go"});
		See(tsv, false, {"{H}", "{TS}"});
		N::ChangeBindings({Net("{H}"), Net("{TS}")}, tsv, [](Settings& s) {
			s.switchOnUnknownNetwork = true;
			s.unknownNetworkProfile = "On the go";
		});
		tsv.activeProfile = "Home";
		Check(See(tsv, false, {"{TS}", "{CAFE}"}) && tsv.activeProfile == "On the go",
			"first start with a permanent VPN in the place: in the cafe it still changes");
	}
	{
		Settings aw = WithProfiles({"Work", "On the go", "Home"}, "On the go");
		aw.networkProfiles.push_back(Bind("{LAN}", "Dock", "Work"));
		aw.networkProfiles.push_back(Bind("{H}", "Home net", none, true));
		See(aw, false, {"{LAN}", "{W}"});
		See(aw, true, {"{W}"});
		Check(aw.networkPlace.empty() && aw.networkExtras == Ids{"{w}"}
			&& !N::PlaceConnected({Net("{H}")}, aw) && !See(aw, true, {"{H}"})
			&& aw.networkExtras.empty(),
			"on the go, then for long only the home net (no switch): forget everything");
		aw.activeProfile = "Home";
		Check(See(aw, false, {"{W}"}) && aw.activeProfile == "On the go",
			"next day in the office Wi-Fi: the profile for others again");
		Settings ow = WithProfiles({"Work", "On the go", "Strict"}, "On the go");
		ow.networkProfiles.push_back(Bind("{LAN}", "Dock", "Work"));
		See(ow, false, {"{LAN}", "{W}"});
		See(ow, true, {"{W}"});
		N::ChangeBindings({}, ow, [](Settings& s) { s.unknownNetworkProfile = "Strict"; });
		Check(ow.networkExtras.empty() && See(ow, false, {"{W}"}) && ow.activeProfile == "Strict",
			"profile for others changed offline applies at the next connection");
	}
	{
		Settings gd = WithProfiles({"Work", "On the go", "Strict"}, "On the go");
		gd.networkProfiles.push_back(Bind("{LAN}", "Dock", "Work"));
		See(gd, false, {"{LAN}", "{W}"});
		Check(!N::ChangeBindings({Net("{W}")}, gd, [](Settings& s) {
			s.unknownNetworkProfile = "Strict";
		}) && gd.activeProfile == "Work" && !See(gd, false, {"{LAN}", "{W}"})
			&& gd.activeProfile == "Work",
			"undocked \"other networks\" changed, docked again: still Work");
		Check(See(gd, true, {"{W}"}) && gd.activeProfile == "Strict",
			"... when the grace period ends, the Wi-Fi's changed profile applies");
		Settings gv = WithProfiles({"Home", "Work"});
		gv.networkProfiles.push_back(Bind("{H}", "Home net", "Home"));
		See(gv, false, {"{H}"});
		See(gv, false, {"{H}", "{VETH}"});
		Check(N::ChangeBindings({Net("{VETH}")}, gv, [](Settings& s) {
			s.networkProfiles[0].profile = "Work";
		}) && gv.activeProfile == "Work" && !See(gv, false, {"{H}", "{VETH}"})
			&& gv.activeProfile == "Work",
			"Wi-Fi dropout, home net rebound meanwhile: applies at once and stays");
	}
	{
		Settings fs2 = WithProfiles({"Home", "On the go"}, "On the go");
		See(fs2, false, {"{H}", "{VETH}"});
		N::ChangeBindings({Net("{H}"), Net("{VETH}")}, fs2, [&](Settings& s) {
			N::SetBinding(s, "{H}", Bind("{H}", "Home net", none, true));
		});
		fs2.activeProfile = "Home";
		Check(!See(fs2, false, {"{H}", "{VETH}", "{VPN}"}) && fs2.activeProfile == "Home",
			"home net without switching, VPN comes along: the hand-picked profile stays");
		Check(See(fs2, false, {"{VETH}", "{CAFE}"}) && fs2.activeProfile == "On the go",
			"... in the cafe it changes although the adapter stays connected");
	}
	{
		Settings bh = WithProfiles({"Work", "On the go", "Home", "Strict"}, "On the go");
		bh.networkProfiles.push_back(Bind("{LAN}", "Dock", "Work"));
		bh.networkProfiles.push_back(Bind("{H}", "Home net", none, true));
		See(bh, false, {"{CAFE}"});
		N::ChooseByHand({Net("{CAFE}")}, bh, "Strict");
		Check(bh.activeProfile == "Strict" && bh.networkPlace == Ids{"{cafe}"},
			"picked by hand at the place: the place stays");
		N::ChooseByHand({Net("{H}")}, bh, "Home");
		Check(bh.networkPlace.empty() && See(bh, false, {"{CAFE}"})
			&& bh.activeProfile == "On the go",
			"picked at home only briefly: next day in the cafe the profile for others");
		See(bh, false, {"{LAN}", "{W}"});
		N::ChooseByHand({Net("{W}")}, bh, "Strict");
		Check(!See(bh, true, {"{W}"}) && bh.activeProfile == "Strict"
			&& See(bh, false, {"{LAN}", "{W}"}) && bh.activeProfile == "Work",
			"picked undocked: stays after the grace period; docked again Work applies");
	}
	{
		Settings ua = WithProfiles({"Work", "On the go", "Strict"}, "On the go");
		ua.networkProfiles.push_back(Bind("{LAN}", "Dock", "Work"));
		See(ua, false, {"{LAN}", "{W}", "{VETH}"});
		See(ua, true, {"{W}", "{VETH}"});
		ua.activeProfile = "Strict";
		Check(!N::PlaceConnected({Net("{VETH}")}, ua) && !See(ua, false, {"{VETH}"})
			&& !See(ua, false, {"{W}", "{VETH}"}) && ua.activeProfile == "Strict",
			"on the go: Wi-Fi briefly gone and back - the hand-picked profile stays");
		Check(!See(ua, true, {"{VETH}"}) && ua.networkExtras == Ids{"{veth}"},
			"... missing for longer, it is forgotten");
	}
	{
		Settings tt = WithProfiles({"On the go", "Strict"}, "On the go");
		See(tt, false, {"{CAFE}"});
		See(tt, false, {"{CAFE}", "{T}"});
		Check(N::ChangeBindings({Net("{T}")}, tt, [](Settings& s) {
			s.networkProfiles.push_back(Bind("{T}", "Tethering", "Strict"));
		}) && tt.activeProfile == "Strict" && tt.networkPlace == Ids{"{t}"}
			&& See(tt, false, {"{CAFE}"}) && tt.activeProfile == "On the go",
			"Wi-Fi gone, tethering bound: applies at once; Wi-Fi back: the cafe's profile");
		Settings mm = WithProfiles({"Work", "On the go"}, "On the go");
		See(mm, false, {"{LAN2}", "{W2}"});
		N::ChangeBindings({Net("{W2}")}, mm, [](Settings& s) {
			s.networkProfiles.push_back(Bind("{LAN2}", "Cowork LAN", "Work"));
		});
		Check(mm.networkPlace == Ids{"{w2}"} && See(mm, false, {"{LAN2}", "{W2}"})
			&& mm.activeProfile == "Work", "cowork LAN bound while undocked: Work when docking");
		Settings pd = WithProfiles({"Home", "On the go", "Strict"}, "On the go");
		pd.networkProfiles.push_back(Bind("{H}", "Home net", "Home"));
		See(pd, false, {"{H}", "{VETH}"});
		Check(N::ChooseHere({Net("{VETH}")}, pd) == Pc(true, "Home", "{h}")
			&& N::Choose({Net("{VETH}")}, pd).profile == "On the go",
			"Wi-Fi dropout: the fallback still counts the home net");
		Settings hh = WithProfiles({"Work", "On the go", "Home"}, "On the go");
		hh.networkProfiles.push_back(Bind("{LAN}", "Dock", "Work"));
		hh.networkProfiles.push_back(Bind("{D}", "Hotspot", none, true));
		See(hh, false, {"{LAN}", "{W}"});
		See(hh, true, {"{W}"});
		N::ChooseByHand({Net("{D}")}, hh, "Home");
		Check(hh.networkExtras.empty() && See(hh, false, {"{W}"}) && hh.activeProfile == "On the go",
			"back in the office Wi-Fi: the profile for others again");
		Settings gr = WithProfiles({"Work", "On the go", "Guest"}, "On the go");
		gr.networkProfiles.push_back(Bind("{LAN}", "Dock", "Work"));
		See(gr, false, {"{LAN}", "{W}"});
		N::ChangeBindings({Net("{W}")}, gr, [](Settings& s) {
			s.networkProfiles.push_back(Bind("{X}", "X", "Guest"));
		});
		Check(gr.networkPlace == Ids{"{lan}"} && See(gr, true, {"{W}"})
			&& gr.activeProfile == "On the go",
			"undocked, a binding changed during the grace period: still the Wi-Fi's profile after it");
	}
	{
		StableNetworks su;
		auto first = su.Update({ConnectedNetwork{"{U}", "Unidentified", false}}, 0);
		auto at60 = su.Update({ConnectedNetwork{"{U}", "x", false}}, 60000);
		auto at90 = su.Update({ConnectedNetwork{"{U}", "x", false}}, 90000);
		Check(first.first.empty() && first.second == 90000 && at60.first.empty()
			&& at90.first.size() == 1, "an unidentified network only counts after 90 s");
		StableNetworks sn;
		Settings trs = WithProfiles({"Home", "Work"});
		trs.networkProfiles.push_back(Bind("{H}", "Home net", "Home"));
		auto seeAt = [&](int64_t ms, Ids ids) {
			std::vector<ConnectedNetwork> nets;
			for (const std::string& id : ids)
				nets.push_back(Net(id, id));
			Ids stable;
			for (const ConnectedNetwork& n : sn.Update(nets, ms).first)
				stable.push_back(n.id);
			return See(trs, false, stable);
		};
		auto initial = sn.Update({Net("{H}")}, 0);
		Check(initial.first.empty() && initial.second == 5000 && !seeAt(500, {"{H}"})
			&& seeAt(5500, {"{H}"}) && trs.activeProfile == "Home",
			"a network only counts after 5 s connected");
		trs.activeProfile = "Work";
		Check(!seeAt(20000, {}) && !seeAt(22000, {"{IDENT}"}) && !seeAt(24000, {"{H}"})
			&& !seeAt(30000, {"{H}"}) && trs.activeProfile == "Work",
			"waking up: no network, briefly a transitional one, then home again - the hand-picked profile stays");
	}
	{
		Settings ve2 = WithProfiles({"Home", "On the go"});
		Check(See(ve2, false, {"{H}", "{VETH}"}) && ve2.networkPlace.size() == 2,
			"first check without bindings: both networks form the place");
		N::ChangeBindings({Net("{H}"), Net("{VETH}")}, ve2, [&](Settings& s) {
			N::SetBinding(s, "{H}", Bind("{H}", "Home net", "Home"));
			s.switchOnUnknownNetwork = true;
			s.unknownNetworkProfile = "On the go";
		});
		Check(ve2.activeProfile == "Home" && ve2.networkPlace == Ids{"{h}"}
			&& ve2.networkExtras == Ids{"{veth}"},
			"binding the home net makes it alone the place, the adapter an extra");
		Check(See(ve2, false, {"{CAFE}", "{VETH}"}) && ve2.activeProfile == "On the go",
			"in the cafe (adapter still connected) the profile for others applies");
		Settings ve3 = WithProfiles({"Home", "On the go"}, "On the go");
		See(ve3, false, {"{H}", "{VETH}"});
		ve3.networkProfiles.push_back(Bind("{H}", "Home net", "Home"));
		auto shrink = N::Observe({Net("{H}"), Net("{VETH}")}, ve3, false);
		Check(shrink && !shrink->changed && shrink->place == Ids{"{h}"},
			"the check itself shrinks the place to the deciding network");
	}
	{
		Settings dk = WithProfiles({"Work", "On the go"}, "On the go");
		dk.networkProfiles.push_back(Bind("{LAN}", "LAN", "Work"));
		See(dk, false, {"{LAN}", "{WLAN}"});
		NP dock = {Net("{LAN}"), Net("{WLAN}")};
		Check(N::ChangeBindings(dock, dk, [](Settings& s) { s.networkProfiles[0].noSwitch = true; })
			&& dk.activeProfile == "On the go", "LAN on \"don't switch\": the Wi-Fi's profile applies");
		dk.activeProfile = "Work";
		Check(!See(dk, true, {"{LAN}", "{WLAN}"}) && dk.activeProfile == "Work",
			"... and a profile picked by hand afterwards stays, also after the grace period");
		Settings gs = WithProfiles({"Work", "On the go"});
		gs.networkProfiles.push_back(Bind("{GUEST}", "Guest", none, true));
		gs.networkProfiles.push_back(Bind("{LAN}", "LAN", "Work"));
		See(gs, false, {"{GUEST}", "{LAN}"});
		Check(N::ChangeBindings({Net("{GUEST}"), Net("{LAN}")}, gs, [&](Settings& s) {
			N::SetBinding(s, "{GUEST}", Bind("{GUEST}", "Guest", "On the go"));
		}) && gs.activeProfile == "On the go",
			"a previously ignored network gets a profile (with precedence): switch at once");
		gs.activeProfile = "Work";
		Check(!See(gs, false, {"{GUEST}", "{LAN}"}) && gs.activeProfile == "Work",
			"... and the next check doesn't take it for a new network");
		Settings pend = WithProfiles({"Home", "On the go"}, "On the go");
		pend.networkProfiles.push_back(Bind("{H}", "Home net", "Home"));
		See(pend, false, {"{H}"});
		N::ChangeBindings({Net("{CAFE}")}, pend, [](Settings& s) {
			s.networkProfiles.push_back(Bind("{X}", "X", "Home"));
		});
		Check(pend.networkPlace == Ids{"{h}"} && See(pend, false, {"{CAFE}"})
			&& pend.activeProfile == "On the go",
			"a pending network change isn't swallowed by a change in the settings");
		Settings off = WithProfiles({"Home", "Work"});
		off.networkProfiles.push_back(Bind("{H}", "Home net", "Home"));
		See(off, false, {"{H}"});
		Check(!N::ChangeBindings({}, off, [](Settings& s) {
			s.networkProfiles.push_back(Bind("{X}", "X", "Work"));
		}) && off.networkPlace == Ids{"{h}"}, "an unrelated change without a network keeps the place");
		Check(!N::ChangeBindings({}, off, [](Settings& s) { s.networkProfiles[0].profile = "Work"; })
			&& off.networkPlace.empty() && See(off, false, {"{H}"}) && off.activeProfile == "Work",
			"a binding changed without a network applies at the next connection to it");
		off.networkProfiles.push_back(Bind("{D}", "Hotspot", none, true));
		Check(!N::ChangeBindings({Net("{D}")}, off, [](Settings& s) {
			s.networkProfiles[0].profile = "Home";
		}) && off.networkPlace.empty() && See(off, false, {"{H}"}) && off.activeProfile == "Home",
			"... likewise when only a \"don't switch\" network was connected");
	}
	{
		Store st;
		st.directory = MakeTempDir();
		st.settings.profiles.push_back("Home");
		st.settings.networkProfiles.push_back(Bind("{A}", "FRITZ!Box", "Home"));
		st.settings.networkProfiles.push_back(Bind("{D}", "Hotspot", none, true));
		st.settings.switchOnUnknownNetwork = true;
		st.settings.networkPlace = {"{a}"};
		st.settings.networkExtras = {"{vpn}"};
		st.Save();
		Store loaded;
		loaded.Load(st.directory);
		const Settings& l = loaded.settings;
		Check(l.networkProfiles.size() == 2 && l.networkProfiles[0].profile == "Home"
			&& l.networkProfiles[0].name == "FRITZ!Box" && l.switchOnUnknownNetwork
			&& l.networkProfiles[1].noSwitch && !l.networkProfiles[0].noSwitch
			&& l.networkPlace == Ids{"{a}"} && l.networkExtras == Ids{"{vpn}"},
			"bindings and last seen networks are saved and loaded");
	}
}


static void
TestWire()
{
	Connection c = Conn(kWeb, "2606:4700::1", 443, "www.example.com", Proto::Udp,
		Direction::Incoming, 77);
	Connection back = Wire::ToConnection(Json::Parse(Wire::FromConnection(c).Write()));
	Check(back.processPath == kWeb && back.team == 77 && back.direction == Direction::Incoming
		&& back.protocol == Proto::Udp && back.remote == c.remote && back.port == 443
		&& back.hostnames == c.hostnames, "wire: connection round trip");
	PendingAlert a;
	a.id = 9;
	a.created = kNow;
	a.connection = c;
	a.requests = {1, 2, 3};
	auto alerts = Wire::ToAlerts(Json::Parse(Wire::FromAlerts({a}).Write()));
	Check(alerts.size() == 1 && alerts[0].id == 9 && alerts[0].requests.size() == 3
		&& alerts[0].connection.Host() == "www.example.com", "wire: alerts round trip");
	ConnectionRecord r;
	r.connection = c;
	r.host = "www.example.com";
	r.count = 4;
	r.allowed = false;
	r.reason = "Blocklist X";
	ConnectionRecord none = r;
	none.allowed.reset();
	none.pending = true;
	auto history = Wire::ToHistory(Json::Parse(Wire::FromHistory({r, none}).Write()));
	Check(history.size() == 2 && history[0].allowed == false && history[0].count == 4
		&& history[0].reason == "Blocklist X" && history[0].port == 443
		&& !history[1].allowed && history[1].pending, "wire: history round trip");
	Settings s = WithProfiles({"Home"}, "Home");
	s.mode = OperationMode::SilentDeny;
	s.activeProfile = "Home";
	Settings sb = SettingsFromJson(Json::Parse(SettingsToJson(s).Write()));
	Check(sb.mode == OperationMode::SilentDeny && sb.activeProfile == "Home"
		&& sb.unknownNetworkProfile == "Home" && sb.profiles == s.profiles,
		"wire: settings round trip");
	Rule rule = Mk(RuleAction::Deny, kWeb, RemoteKind::Domains, {"example.com"}, "443");
	auto rules = Wire::ToRules(Json::Parse(Wire::FromRules({rule}).Write()));
	Check(rules.size() == 1 && rules[0].id == rule.id && rules[0].SameScope(rule)
		&& rules[0].action == RuleAction::Deny, "wire: rules round trip");
}


int
main()
{
	TestAddresses();
	TestJson();
	TestDns();
	TestRules();
	TestLsRules();
	TestEngine();
	TestEngineReview();
	TestPatternsAndCleanup();
	TestProfiles();
	TestWire();
	if (sFailed == 0)
		printf("All %d checks passed.\n", sCount);
	else
		printf("%d of %d checks failed.\n", sFailed, sCount);
	return sFailed == 0 ? 0 : 1;
}
