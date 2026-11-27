#include "Model.h"

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <random>
#include <sstream>

namespace ps {

std::function<std::string(const char*)> Translate;


std::string
Tr(const char* text)
{
	return Translate ? Translate(text) : std::string(text);
}


std::string
TrF(const char* text, const std::string& a0, const std::string& a1)
{
	std::string s = Tr(text);
	for (auto [key, value] : {std::pair<const char*, const std::string*>{"{0}", &a0},
			{"{1}", &a1}}) {
		size_t at = s.find(key);
		if (at != std::string::npos)
			s.replace(at, 3, *value);
	}
	return s;
}


std::string
TimeToIso(Time t)
{
	time_t value = (time_t)t;
	struct tm tm;
	gmtime_r(&value, &tm);
	char buffer[32];
	strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &tm);
	return buffer;
}


bool
TimeFromIso(const std::string& text, Time& out)
{
	struct tm tm = {};
	int consumed = 0;
	if (sscanf(text.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d%n", &tm.tm_year, &tm.tm_mon,
			&tm.tm_mday, &tm.tm_hour, &tm.tm_min, &tm.tm_sec, &consumed) != 6)
		return false;
	// days since 1970-01-01 for a proleptic Gregorian date (timegm() isn't
	// declared in strict C++ mode on every system)
	int64_t y = tm.tm_year - (tm.tm_mon <= 2);
	const int64_t era = (y >= 0 ? y : y - 399) / 400;
	const int64_t yoe = y - era * 400;
	const int64_t doy = (153 * (tm.tm_mon + (tm.tm_mon > 2 ? -3 : 9)) + 2) / 5
		+ tm.tm_mday - 1;
	const int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	const int64_t days = era * 146097 + doe - 719468;
	out = days * 86400 + tm.tm_hour * 3600 + tm.tm_min * 60 + tm.tm_sec;
	return true;
}


std::string
NewId()
{
	static std::mutex lock;
	static std::mt19937_64 generator{std::random_device{}()};
	std::lock_guard<std::mutex> _(lock);
	char buffer[33];
	snprintf(buffer, sizeof(buffer), "%016llx%016llx",
		(unsigned long long)generator(), (unsigned long long)generator());
	return buffer;
}


std::string
NameOf(const std::string& path)
{
	size_t slash = path.rfind('/');
	return slash == std::string::npos ? path : path.substr(slash + 1);
}


//	#pragma mark - enums as text


namespace {

template<typename E>
struct EnumNames {
	const char* const* names;
	int count;

	const char* Name(E value) const { return names[(int)value]; }
	E Parse(const std::string& text, E fallback) const
	{
		for (int i = 0; i < count; i++) {
			if (EqualsIgnoreCase(text, names[i]))
				return (E)i;
		}
		return fallback;
	}
};

const char* const kActions[] = {"Allow", "Deny"};
const char* const kDirections[] = {"Outgoing", "Incoming"};
const char* const kProtos[] = {"Any", "Tcp", "Udp"};
const char* const kRemotes[] = {"Any", "LocalNet", "Addresses", "Domains", "Hosts",
	"DnsServers"};
const char* const kLifetimes[] = {"Forever", "UntilQuit", "UntilRestart", "Timed"};
const char* const kModes[] = {"Alert", "SilentAllow", "SilentDeny"};

const EnumNames<RuleAction> kActionNames{kActions, 2};
const EnumNames<Direction> kDirectionNames{kDirections, 2};
const EnumNames<Proto> kProtoNames{kProtos, 3};
const EnumNames<RemoteKind> kRemoteNames{kRemotes, 6};
const EnumNames<LifetimeKind> kLifetimeNames{kLifetimes, 4};
const EnumNames<OperationMode> kModeNames{kModes, 3};


Json
string_array(const std::vector<std::string>& list)
{
	Json array = Json::MakeArray();
	for (const std::string& s : list)
		array.Append(s);
	return array;
}


void
set_optional(Json& json, const char* key, const std::optional<std::string>& value)
{
	if (value)
		json.Set(key, *value);
}


std::optional<std::string>
get_optional(const Json& json, const char* key)
{
	if (json[key].IsString())
		return json[key].AsText();
	return std::nullopt;
}

}	// namespace


//	#pragma mark - Rule


bool
Rule::SameScope(const Rule& o) const
{
	if (process != o.process || direction != o.direction || remote != o.remote
		|| protocol != o.protocol || profile != o.profile)
		return false;
	PortSet a, b;
	if (PortSet::Parse(ports, a) && PortSet::Parse(o.ports, b)) {
		if (!a.SameAs(b))
			return false;
	} else if (Trim(ports) != Trim(o.ports))
		return false;
	std::set<std::string> mine, theirs;
	for (const std::string& t : targets)
		mine.insert(NormName(t));
	for (const std::string& t : o.targets)
		theirs.insert(NormName(t));
	return mine == theirs;
}


std::string
Rule::ProcessName() const
{
	if (AnyProcess())
		return Tr("Any process");
	if (Components::IsComponent(process))
		return Components::Title(process);
	std::string component = Components::Of(process);
	if (!component.empty())
		return Components::Title(component) + " · " + NameOf(process);
	return NameOf(process);
}


std::string
Rule::Describe() const
{
	const bool outgoing = direction == Direction::Outgoing;
	std::string verb = action == RuleAction::Allow
		? (outgoing ? Tr("Allow outgoing connections")
			: Tr("Allow incoming connections"))
		: (outgoing ? Tr("Deny outgoing connections")
			: Tr("Deny incoming connections"));
	std::string list;
	for (const std::string& t : targets)
		list += (list.empty() ? "" : ", ") + t;
	std::string target;
	switch (remote) {
		case RemoteKind::Any:
			target = outgoing ? Tr("to any server") : Tr("from any computer");
			break;
		case RemoteKind::LocalNet:
			target = outgoing ? Tr("to the local network")
				: Tr("from the local network");
			break;
		case RemoteKind::DnsServers:
			target = outgoing ? Tr("to the system's DNS servers")
				: Tr("from the system's DNS servers");
			break;
		case RemoteKind::Domains:
			target = outgoing ? TrF("to domain {0}", list)
				: TrF("from domain {0}", list);
			break;
		default:
			target = outgoing ? TrF("to {0}", list) : TrF("from {0}", list);
	}
	PortSet set;
	std::string port = PortSet::Parse(ports, set) && !set.Any()
		? TrF(", port {0}", ports) : "";
	std::string proto = protocol == Proto::Any ? ""
		: protocol == Proto::Tcp ? " (TCP)" : " (UDP)";
	return verb + " " + target + port + proto;
}


std::string
Rule::DescribeLifetime() const
{
	switch (lifetime) {
		case LifetimeKind::UntilQuit:
			return Tr("Until quit");
		case LifetimeKind::UntilRestart:
			return Tr("Until restart");
		case LifetimeKind::Timed:
			if (expires) {
				time_t t = (time_t)*expires;
				struct tm tm;
				localtime_r(&t, &tm);
				char buffer[64];
				strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M", &tm);
				return TrF("Until {0}", buffer);
			}
			[[fallthrough]];
		default:
			return Tr("Forever");
	}
}


Json
Rule::ToJson() const
{
	Json j = Json::MakeObject();
	j.Set("Id", id);
	j.Set("Enabled", enabled);
	j.Set("Action", kActionNames.Name(action));
	j.Set("Process", process);
	j.Set("Direction", kDirectionNames.Name(direction));
	j.Set("Remote", kRemoteNames.Name(remote));
	j.Set("Targets", string_array(targets));
	j.Set("Ports", ports);
	j.Set("Protocol", kProtoNames.Name(protocol));
	j.Set("HighPriority", highPriority);
	j.Set("Lifetime", kLifetimeNames.Name(lifetime));
	if (expires)
		j.Set("Expires", TimeToIso(*expires));
	j.Set("QuitTeam", (int)quitTeam);
	if (!bootId.empty())
		j.Set("BootId", bootId);
	set_optional(j, "Profile", profile);
	j.Set("Notes", notes);
	j.Set("Created", TimeToIso(created));
	j.Set("Factory", factory);
	return j;
}


bool
Rule::FromJson(const Json& j, Rule& r)
{
	if (!j.IsObject())
		return false;
	r = Rule();
	if (j["Id"].IsString())
		r.id = j["Id"].AsText();
	r.enabled = j["Enabled"].AsBool(true);
	r.action = kActionNames.Parse(j["Action"].AsText(), RuleAction::Allow);
	r.process = j["Process"].AsText();
	r.direction = kDirectionNames.Parse(j["Direction"].AsText(),
		Direction::Outgoing);
	r.remote = kRemoteNames.Parse(j["Remote"].AsText(), RemoteKind::Any);
	r.targets = j["Targets"].Strings();
	r.ports = j["Ports"].AsText();
	r.protocol = kProtoNames.Parse(j["Protocol"].AsText(), Proto::Any);
	r.highPriority = j["HighPriority"].AsBool();
	r.lifetime = kLifetimeNames.Parse(j["Lifetime"].AsText(),
		LifetimeKind::Forever);
	Time t;
	if (TimeFromIso(j["Expires"].AsText(), t))
		r.expires = t;
	r.quitTeam = (int32_t)j["QuitTeam"].AsNumber();
	r.bootId = j["BootId"].AsText();
	r.profile = get_optional(j, "Profile");
	r.notes = j["Notes"].AsText();
	if (TimeFromIso(j["Created"].AsText(), t))
		r.created = t;
	r.factory = j["Factory"].AsBool();
	return true;
}


std::string
Connection::ProcessName() const
{
	return processPath.empty() ? Tr("Unknown process") : NameOf(processPath);
}


bool
Settings::HasProfile(const std::string& name) const
{
	return std::find(profiles.begin(), profiles.end(), name) != profiles.end();
}


//	#pragma mark - Store


Json
SettingsToJson(const Settings& s)
{
	Json js = Json::MakeObject();
	js.Set("Mode", kModeNames.Name(s.mode));
	js.Set("FilterEnabled", s.filterEnabled);
	js.Set("MonitorIncoming", s.monitorIncoming);
	set_optional(js, "ActiveProfile", s.activeProfile);
	js.Set("Profiles", string_array(s.profiles));
	Json bindings = Json::MakeArray();
	for (const NetworkProfile& b : s.networkProfiles) {
		Json jb = Json::MakeObject();
		jb.Set("NetworkId", b.networkId);
		jb.Set("Name", b.name);
		set_optional(jb, "Profile", b.profile);
		jb.Set("NoSwitch", b.noSwitch);
		bindings.Append(jb);
	}
	js.Set("NetworkProfiles", bindings);
	js.Set("SwitchOnUnknownNetwork", s.switchOnUnknownNetwork);
	set_optional(js, "UnknownNetworkProfile", s.unknownNetworkProfile);
	js.Set("NetworkPlace", string_array(s.networkPlace));
	js.Set("NetworkExtras", string_array(s.networkExtras));
	js.Set("BlocklistAutoUpdate", s.blocklistAutoUpdate);
	js.Set("GroupLists", s.groupLists);
	js.Set("FactoryRulesCreated", s.factoryRulesCreated);
	js.Set("FactoryRulesVersion", s.factoryRulesVersion);
	js.Set("FirstRunDone", s.firstRunDone);

	return js;
}


Json
Store::ToJson() const
{
	Json js = SettingsToJson(settings);
	Json jr = Json::MakeArray();
	for (const Rule& r : rules)
		jr.Append(r.ToJson());
	Json jl = Json::MakeArray();
	for (const Blocklist& b : blocklists) {
		Json o = Json::MakeObject();
		o.Set("Id", b.id);
		o.Set("Name", b.name);
		o.Set("Url", b.url);
		o.Set("Enabled", b.enabled);
		if (b.updated)
			o.Set("Updated", TimeToIso(*b.updated));
		o.Set("Count", b.count);
		jl.Append(o);
	}

	Json root = Json::MakeObject();
	root.Set("Settings", js);
	root.Set("Rules", jr);
	root.Set("Blocklists", jl);
	return root;
}


Settings
SettingsFromJson(const Json& js)
{
	Settings s;
	s.mode = kModeNames.Parse(js["Mode"].AsText(), OperationMode::Alert);
	s.filterEnabled = js["FilterEnabled"].AsBool(true);
	s.monitorIncoming = js["MonitorIncoming"].AsBool(true);
	s.activeProfile = get_optional(js, "ActiveProfile");
	s.profiles = js["Profiles"].Strings();
	for (const Json& jb : js["NetworkProfiles"].Items()) {
		NetworkProfile b;
		b.networkId = jb["NetworkId"].AsText();
		b.name = jb["Name"].AsText();
		b.profile = get_optional(jb, "Profile");
		b.noSwitch = jb["NoSwitch"].AsBool();
		s.networkProfiles.push_back(b);
	}
	s.switchOnUnknownNetwork = js["SwitchOnUnknownNetwork"].AsBool();
	s.unknownNetworkProfile = get_optional(js, "UnknownNetworkProfile");
	s.networkPlace = js["NetworkPlace"].Strings();
	s.networkExtras = js["NetworkExtras"].Strings();
	s.blocklistAutoUpdate = js["BlocklistAutoUpdate"].AsBool(true);
	// missing in an older config.json: on
	s.groupLists = js["GroupLists"].AsBool(true);
	s.factoryRulesCreated = js["FactoryRulesCreated"].AsBool();
	s.factoryRulesVersion = (int)js["FactoryRulesVersion"].AsNumber();
	s.firstRunDone = js["FirstRunDone"].AsBool();

	return s;
}


void
Store::FromJson(const Json& root)
{
	settings = SettingsFromJson(root["Settings"]);
	rules.clear();
	blocklists.clear();

	for (const Json& jr : root["Rules"].Items()) {
		Rule r;
		if (Rule::FromJson(jr, r))
			rules.push_back(r);
	}
	for (const Json& o : root["Blocklists"].Items()) {
		Blocklist b;
		if (o["Id"].IsString())
			b.id = o["Id"].AsText();
		b.name = o["Name"].AsText();
		b.url = o["Url"].AsText();
		b.enabled = o["Enabled"].AsBool(true);
		Time t;
		if (TimeFromIso(o["Updated"].AsText(), t))
			b.updated = t;
		b.count = (int)o["Count"].AsNumber();
		blocklists.push_back(b);
	}
}


std::string
Store::_ListPath(const std::string& id) const
{
	return directory + "/blocklists/" + id + ".txt";
}


static bool
read_file(const std::string& path, std::string& out)
{
	std::ifstream in(path, std::ios::binary);
	if (!in)
		return false;
	std::stringstream buffer;
	buffer << in.rdbuf();
	out = buffer.str();
	return true;
}


// Writes a temporary file always afresh: an existing one (possibly planted,
// such as a link to someone else's file) is removed, not written through.
static bool
write_fresh(const std::string& path, const std::string& content)
{
	unlink(path.c_str());
	FILE* file = fopen(path.c_str(), "wx");
	if (file == NULL)
		return false;
	bool ok = fwrite(content.data(), 1, content.size(), file) == content.size();
	ok = fflush(file) == 0 && ok;
	ok = fsync(fileno(file)) == 0 && ok;
	return fclose(file) == 0 && ok;
}


bool
Store::Load(const std::string& dir, std::string* error)
{
	directory = dir;
	const std::string path = dir + "/config.json";
	std::string text;
	bool ok = true;
	if (read_file(path, text)) {
		try {
			FromJson(Json::Parse(text));
		} catch (const JsonError& e) {
			// with a time stamp, so a second failure keeps the first copy
			char stamp[32];
			time_t now = time(NULL);
			struct tm tm;
			localtime_r(&now, &tm);
			strftime(stamp, sizeof(stamp), "%Y%m%d-%H%M%S", &tm);
			std::string copy = path + ".broken-" + stamp;
			write_fresh(copy, text);
			if (error != NULL) {
				*error = "config.json unreadable, starting with factory "
					"settings (copy: " + copy + "): " + e.what();
			}
			FromJson(Json::MakeObject());
			ok = false;
		}
	}
	for (Blocklist& b : blocklists) {
		std::string list;
		if (!read_file(_ListPath(b.id), list))
			continue;
		auto domains = std::make_shared<Blocklist::DomainSet>();
		std::istringstream lines(list);
		std::string line;
		while (std::getline(lines, line)) {
			if (!line.empty())
				domains->insert(line);
		}
		b.domains = domains;
	}
	return ok;
}


Store::Snapshot
Store::TakeSnapshot()
{
	std::lock_guard<std::mutex> _(fFileLock);
	return Snapshot{ToJson().Write(2), ++fNextVersion};
}


bool
Store::Write(const Snapshot& snapshot, std::string* error)
{
	std::lock_guard<std::mutex> _(fFileLock);
	if (snapshot.version <= fWrittenVersion)
		return true;
	mkdir(directory.c_str(), 0700);
	const std::string path = directory + "/config.json";
	if (!write_fresh(path + ".tmp", snapshot.json)
		|| rename((path + ".tmp").c_str(), path.c_str()) != 0) {
		if (error != NULL)
			*error = "saving " + path + " failed";
		return false;
	}
	fWrittenVersion = snapshot.version;
	return true;
}


bool
Store::SaveBlocklist(const Blocklist& list)
{
	std::lock_guard<std::mutex> _(fFileLock);
	mkdir(directory.c_str(), 0700);
	mkdir((directory + "/blocklists").c_str(), 0700);
	std::vector<std::string> sorted(list.domains->begin(), list.domains->end());
	std::sort(sorted.begin(), sorted.end());
	std::string content;
	for (const std::string& d : sorted)
		content += d + "\n";
	const std::string path = _ListPath(list.id);
	return write_fresh(path + ".tmp", content)
		&& rename((path + ".tmp").c_str(), path.c_str()) == 0;
}


void
Store::DeleteBlocklistFile(const Blocklist& list)
{
	std::lock_guard<std::mutex> _(fFileLock);
	unlink(_ListPath(list.id).c_str());
}


//	#pragma mark - Components


namespace Components {

const char* const kPackageUpdates = "@package-updates";

bool
IsComponent(const std::string& process)
{
	return !process.empty() && process[0] == '@';
}


std::string
Of(const std::string& path)
{
	// /boot/system is the read-only system package tree: only the package
	// daemon can put a program there.
	static const char* const kUpdates[] = {
		"/boot/system/bin/pkgman",
		"/boot/system/apps/HaikuDepot",
		"/boot/system/apps/SoftwareUpdater",
	};
	for (const char* p : kUpdates) {
		if (path == p)
			return kPackageUpdates;
	}
	return "";
}


std::string
Title(const std::string& component)
{
	if (component == kPackageUpdates)
		return Tr("Software updates");
	return component;
}

}	// namespace Components


//	#pragma mark - FactoryRules


namespace FactoryRules {

// 1: DNS to the system's DNS servers, DHCP and discovery into the local
// network, software updates, time synchronisation.
const int kVersion = 1;

std::vector<Rule>
Create()
{
	auto make = [](const std::string& process, RemoteKind remote,
			const std::string& ports, Proto proto, const char* notes) {
		Rule r;
		r.action = RuleAction::Allow;
		r.process = process;
		r.remote = remote;
		r.ports = ports;
		r.protocol = proto;
		r.factory = true;
		r.notes = Tr(notes);
		return r;
	};
	return {
		// only to the configured DNS servers: else port 53 would be an open
		// tunnel to every server in the world
		make("", RemoteKind::DnsServers, "53", Proto::Any,
			PS_MARK("Name resolution (DNS)")),
		make("", RemoteKind::LocalNet, "67, 68, 546, 547", Proto::Udp,
			PS_MARK("Address assignment (DHCP)")),
		make("", RemoteKind::LocalNet, "1900, 5353, 5355", Proto::Udp,
			PS_MARK("Discover devices on the local network (mDNS, LLMNR, SSDP)")),
		make(Components::kPackageUpdates, RemoteKind::Any, "", Proto::Any,
			PS_MARK("Software updates (pkgman, HaikuDepot, SoftwareUpdater)")),
		make("/boot/system/preferences/Time", RemoteKind::Any, "123", Proto::Udp,
			PS_MARK("Time synchronisation (NTP)")),
	};
}


void
Ensure(Store& store)
{
	Settings& s = store.settings;
	if (!s.factoryRulesCreated) {
		store.rules.erase(std::remove_if(store.rules.begin(), store.rules.end(),
			[](const Rule& r) { return r.factory; }), store.rules.end());
		std::vector<Rule> created = Create();
		store.rules.insert(store.rules.begin(), created.begin(), created.end());
		s.factoryRulesCreated = true;
	}
	s.factoryRulesVersion = kVersion;
}

}	// namespace FactoryRules

}	// namespace ps
