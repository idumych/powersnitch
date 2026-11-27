#include "LsRules.h"

#include <cctype>

namespace ps {

namespace LsRules {

const std::vector<Preset> kPresets = {
	{"Peter Lowe (Ads, Tracking)", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext"},
	{"StevenBlack (Ads, Malware)", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"},
	{"Hagezi Light (Ads, Tracking, Telemetry)", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt"},
};


static void
add_domain(std::unordered_set<std::string>& set, const std::string& input)
{
	std::string d = NormName(input);
	if (d.size() < 4 || d.size() > 253 || d.find('.') == std::string::npos
		|| d == "0.0.0.0" || d == "localhost.localdomain")
		return;
	for (char c : d) {
		if (!(isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_'))
			return;
	}
	IpKey ip;
	if (IpKey::Parse(d, ip))
		return;
	set.insert(d);
}


static bool
parse_rule(const Json& o, Rule& r)
{
	const std::string action = ToLower(o["action"].AsText());
	// "ask" means "no rule" here
	if (action != "allow" && action != "deny")
		return false;
	r = Rule();
	r.action = action == "allow" ? RuleAction::Allow : RuleAction::Deny;
	r.direction = EqualsIgnoreCase(o["direction"].AsText(), "incoming")
		? Direction::Incoming : Direction::Outgoing;
	r.highPriority = EqualsIgnoreCase(o["priority"].AsText(), "high");
	r.enabled = !o["disabled"].AsBool(false);
	r.notes = o["notes"].AsText();
	const std::string process = o["process"].AsText();
	r.process = EqualsIgnoreCase(process, "any") ? "" : process;
	const std::string ports = o["ports"].AsText();
	r.ports = EqualsIgnoreCase(ports, "any") ? "" : ports;
	PortSet set;
	if (!PortSet::Parse(r.ports, set))
		return false;
	const std::string proto = ToLower(o["protocol"].AsText());
	r.protocol = proto == "tcp" || proto == "6" ? Proto::Tcp
		: proto == "udp" || proto == "17" ? Proto::Udp : Proto::Any;

	std::vector<std::string> hosts = o["remote-hosts"].Strings();
	std::vector<std::string> domains = o["remote-domains"].Strings();
	std::vector<std::string> addresses = o["remote-addresses"].Strings();
	const std::string remote = ToLower(o["remote"].AsText());
	if (!hosts.empty()) {
		r.remote = RemoteKind::Hosts;
		r.targets = hosts;
	} else if (!domains.empty()) {
		r.remote = RemoteKind::Domains;
		r.targets = domains;
	} else if (!addresses.empty()) {
		r.remote = RemoteKind::Addresses;
		for (const std::string& a : addresses) {
			for (const std::string& part : Split(a, ","))
				r.targets.push_back(part);
		}
	} else if (remote == "local-net" || remote == "multicast"
		|| remote == "broadcast" || remote == "bonjour")
		r.remote = RemoteKind::LocalNet;
	else if (remote == "dns-servers")
		r.remote = RemoteKind::DnsServers;
	else if (remote.empty() || remote == "any")
		r.remote = RemoteKind::Any;
	else
		return false;	// such as "bpf", which has no counterpart here
	return true;
}


Document
Parse(const std::string& content)
{
	Document doc;
	size_t first = content.find_first_not_of(" \t\r\n\xef\xbb\xbf");
	if (first != std::string::npos && content[first] == '{') {
		Json root = Json::Parse(content);
		doc.name = root["name"].AsText();
		doc.description = root["description"].AsText();
		for (const char* key : {"denied-remote-domains", "denied-remote-hosts"}) {
			for (const std::string& d : root[key].Strings())
				add_domain(doc.denied, d);
		}
		for (const Json& o : root["rules"].Items()) {
			Rule r;
			if (o.IsObject() && parse_rule(o, r))
				doc.rules.push_back(r);
		}
		return doc;
	}

	size_t start = 0;
	while (start <= content.size()) {
		size_t end = content.find('\n', start);
		std::string line = content.substr(start,
			end == std::string::npos ? std::string::npos : end - start);
		start = end == std::string::npos ? content.size() + 1 : end + 1;

		size_t hash = line.find('#');
		if (hash != std::string::npos)
			line = line.substr(0, hash);
		line = Trim(line);
		if (line.empty() || line[0] == '!' || line[0] == '[')
			continue;
		if (line.compare(0, 2, "||") == 0) {
			size_t stop = line.find_first_of("^/$", 2);
			add_domain(doc.denied, line.substr(2,
				stop == std::string::npos ? std::string::npos : stop - 2));
			continue;
		}
		// hosts format: "0.0.0.0 domain"; else the domain stands alone
		std::vector<std::string> parts = Split(line, " \t");
		IpKey ip;
		add_domain(doc.denied, parts.size() >= 2 && IpKey::Parse(parts[0], ip)
			? parts[1] : parts[0]);
	}
	return doc;
}


std::string
Export(const std::string& name, const std::vector<Rule>& rules)
{
	Json list = Json::MakeArray();
	for (const Rule& r : rules) {
		Json o = Json::MakeObject();
		o.Set("action", r.action == RuleAction::Allow ? "allow" : "deny");
		o.Set("process", r.AnyProcess() ? "any" : r.process);
		o.Set("direction", r.direction == Direction::Incoming ? "incoming"
			: "outgoing");
		o.Set("priority", r.highPriority ? "high" : "regular");
		if (!r.enabled)
			o.Set("disabled", true);
		PortSet set;
		if (PortSet::Parse(r.ports, set) && !set.Any())
			o.Set("ports", r.ports);
		if (r.protocol != Proto::Any)
			o.Set("protocol", r.protocol == Proto::Tcp ? "tcp" : "udp");
		Json targets = Json::MakeArray();
		for (const std::string& t : r.targets)
			targets.Append(t);
		switch (r.remote) {
			case RemoteKind::Any: o.Set("remote", "any"); break;
			case RemoteKind::LocalNet: o.Set("remote", "local-net"); break;
			case RemoteKind::DnsServers: o.Set("remote", "dns-servers"); break;
			case RemoteKind::Hosts: o.Set("remote-hosts", targets); break;
			case RemoteKind::Domains: o.Set("remote-domains", targets); break;
			default:
			{
				std::string joined;
				for (const std::string& t : r.targets)
					joined += (joined.empty() ? "" : ", ") + t;
				o.Set("remote-addresses", joined);
			}
		}
		if (!r.notes.empty())
			o.Set("notes", r.notes);
		list.Append(o);
	}
	Json root = Json::MakeObject();
	root.Set("name", name);
	root.Set("description", "PowerSnitch");
	root.Set("rules", list);
	return root.Write(2);
}

}	// namespace LsRules

}	// namespace ps
