#include "Engine.h"

#include <algorithm>
#include <ctime>

#include "Cleanup.h"

namespace ps {

static const Time kTcpTtl = 30, kUdpTtl = 120, kDnsQueryTtl = 15;


//	#pragma mark - ConnectionLog


void
ConnectionLog::Add(const Connection& c, std::optional<bool> allowed,
	const std::string& reason, Time now)
{
	std::lock_guard<std::mutex> _(fLock);
	Key key{c.processPath, c.Host(), c.port, c.protocol, c.direction};
	auto found = fRecords.find(key);
	if (found == fRecords.end()) {
		if (fRecords.size() >= kMax) {
			// drop a tenth of the longest idle rows at once, so this doesn't
			// happen on every new row
			std::vector<std::pair<int64_t, Key>> byActivity;
			for (const auto& entry : fRecords)
				byActivity.push_back({entry.second.activity, entry.first});
			std::sort(byActivity.begin(), byActivity.end());
			for (size_t i = 0; i < kMax / 10 && i < byActivity.size(); i++)
				fRecords.erase(byActivity[i].second);
		}
		ConnectionRecord record;
		record.processPath = c.processPath;
		record.host = c.Host();
		record.remote = c.remote;
		record.port = c.port;
		record.protocol = c.protocol;
		record.direction = c.direction;
		found = fRecords.emplace(key, record).first;
	}
	ConnectionRecord& r = found->second;
	r.activity = ++fClock;
	r.lastSeen = now;
	r.count++;
	r.allowed = allowed;
	r.pending = !allowed.has_value();
	r.reason = reason;
	r.connection = c;
	fVersion++;
}


void
ConnectionLog::Reevaluate(const std::function<std::optional<std::pair<bool,
	std::string>>(const Connection&)>& decide, const std::string& noRule)
{
	std::lock_guard<std::mutex> _(fLock);
	bool changed = false;
	for (auto& entry : fRecords) {
		ConnectionRecord& r = entry.second;
		if (r.pending)
			continue;
		auto d = decide(r.connection);
		std::optional<bool> allowed;
		if (d)
			allowed = d->first;
		const std::string reason = d ? d->second : noRule;
		if (allowed == r.allowed && reason == r.reason)
			continue;
		r.allowed = allowed;
		r.reason = reason;
		changed = true;
	}
	if (changed)
		fVersion++;
}


std::vector<ConnectionRecord>
ConnectionLog::Snapshot() const
{
	std::lock_guard<std::mutex> _(fLock);
	std::vector<ConnectionRecord> list;
	for (const auto& entry : fRecords)
		list.push_back(entry.second);
	return list;
}


void
ConnectionLog::Clear()
{
	std::lock_guard<std::mutex> _(fLock);
	fRecords.clear();
	fVersion++;
}


int64_t
ConnectionLog::Version() const
{
	std::lock_guard<std::mutex> _(fLock);
	return fVersion;
}


//	#pragma mark - Engine


Engine::Engine(Store& store, const std::string& bootId, std::function<Time()> now)
	:
	fStore(store),
	fBootId(bootId),
	fNow(now ? now : [] { return (Time)time(NULL); })
{
	fRules = RuleSet::Build(fStore, fBootId);
}


std::vector<PendingAlert>
Engine::Alerts() const
{
	std::lock_guard<std::mutex> _(fLock);
	return fAlerts;
}


bool
Engine::_IsSelf(const std::string& path) const
{
	return !selfPath.empty() && path == selfPath;
}


std::string
Engine::_QuestionKey(const Connection& c)
{
	return std::to_string((int)c.direction) + "|" + std::to_string((int)c.protocol)
		+ "|" + std::to_string(c.port) + "|" + c.remote.ToString() + "|"
		+ c.processPath;
}


void
Engine::_Rebuild()
{
	fRules = RuleSet::Build(fStore, fBootId, fDnsServers);
	fGeneration++;
}


void
Engine::_Send(const Answers& answers)
{
	if (!hooks.answer)
		return;
	for (const auto& a : answers)
		hooks.answer(a.first, a.second);
}


static std::string
silent_reason(bool allow)
{
	return allow ? Tr("Silent mode: allow all") : Tr("Silent mode: deny all");
}


Answer
Engine::Decide(const Request& request, Time* keep)
{
	bool changed = false;
	Answer result;
	if (keep != NULL)
		*keep = 0;
	{
		std::lock_guard<std::mutex> _(fLock);
		const Settings& s = fStore.settings;
		const bool incoming = request.direction == Direction::Incoming;
		if (!s.filterEnabled || (incoming && !s.monitorIncoming))
			return Answer::Allow;
		// Expired rules don't match (RuleSet checks); Tick() removes them.
		const Time now = fNow();

		Connection conn;
		conn.processPath = request.processPath;
		conn.team = request.team;
		conn.direction = request.direction;
		conn.protocol = request.protocol;
		conn.remote = request.remote;
		conn.port = incoming ? request.localPort : request.remotePort;
		conn.hostnames = fHosts.Lookup(request.remote);

		if (_IsSelf(conn.processPath))
			return Answer::Allow;

		const std::string question = _QuestionKey(conn);
		auto recent = fRecent.find(question);
		if (recent != fRecent.end() && recent->second.generation == fGeneration
			&& recent->second.expires > now) {
			if (keep != NULL)
				*keep = recent->second.expires - now;
			return recent->second.allow ? Answer::Allow : Answer::Deny;
		}

		Decision d = fRules->Evaluate(conn, now);
		std::string reason = d.Reason();
		std::optional<bool> allow;
		if (d.action)
			allow = *d.action == RuleAction::Allow;
		else if (s.mode != OperationMode::Alert) {
			allow = s.mode == OperationMode::SilentAllow;
			reason = silent_reason(*allow);
		}

		if (allow) {
			fHistory.Add(conn, allow, reason, now);
			return *allow ? Answer::Allow : Answer::Deny;
		}

		// further attempts of the same program to the same remote join the
		// open alert
		auto alert = std::find_if(fAlerts.begin(), fAlerts.end(),
			[&](const PendingAlert& a) { return _QuestionKey(a.connection) == question; });
		if (alert == fAlerts.end()) {
			// a program with hundreds of remotes (file sharing) shouldn't
			// raise hundreds of windows
			if (fAlerts.size() >= kMaxAlerts)
				return Answer::Deny;
			PendingAlert created;
			created.id = ++fNextAlertId;
			created.connection = conn;
			created.created = now;
			created.lastRequest = now;
			fAlerts.push_back(created);
			alert = fAlerts.end() - 1;
			changed = true;
		}
		if (alert->requests.size() >= kMaxRequestsPerAlert)
			return Answer::Deny;
		// the alert window counts the waiting attempts: at most once a second
		changed |= alert->lastRequest != now;
		alert->requests.push_back(request.id);
		alert->lastRequest = now;
		fHistory.Add(conn, std::nullopt, "", now);
		result = Answer::Held;
	}
	if (changed && hooks.alertsChanged)
		hooks.alertsChanged();
	return result;
}


void
Engine::_Finish(PendingAlert& alert, bool allow, const std::string& reason,
	Answers& answers)
{
	const Time now = fNow();
	for (uint32_t id : alert.requests)
		answers.push_back({id, allow});
	fRecent[_QuestionKey(alert.connection)] = Recent{allow, fGeneration,
		now + (alert.connection.protocol == Proto::Tcp ? kTcpTtl : kUdpTtl)};
	fHistory.Add(alert.connection, allow, reason, now);
	const int64_t id = alert.id;
	fAlerts.erase(std::remove_if(fAlerts.begin(), fAlerts.end(),
		[&](const PendingAlert& a) { return a.id == id; }), fAlerts.end());
}


void
Engine::_Reevaluate(Answers& answers)
{
	// open alerts that a rule now answers settle themselves
	const Time now = fNow();
	const Settings& s = fStore.settings;
	std::vector<PendingAlert> alerts = fAlerts;
	for (PendingAlert& alert : alerts) {
		Decision d = fRules->Evaluate(alert.connection, now);
		if (d.action)
			_Finish(alert, *d.action == RuleAction::Allow, d.Reason(), answers);
		else if (s.mode != OperationMode::Alert || !s.filterEnabled) {
			_Finish(alert, s.mode != OperationMode::SilentDeny || !s.filterEnabled,
				Tr("Silent mode"), answers);
		}
	}
}


void
Engine::_RefreshHistory()
{
	const Settings& s = fStore.settings;
	if (!s.filterEnabled)
		return;
	const Time now = fNow();
	auto rules = fRules;
	fHistory.Reevaluate([&](const Connection& c)
			-> std::optional<std::pair<bool, std::string>> {
		if (_IsSelf(c.processPath))
			return std::make_pair(true, std::string());
		Decision d = rules->Evaluate(c, now);
		if (d.action)
			return std::make_pair(*d.action == RuleAction::Allow, d.Reason());
		if (s.mode == OperationMode::Alert)
			return std::nullopt;
		const bool allow = s.mode == OperationMode::SilentAllow;
		return std::make_pair(allow, silent_reason(allow));
	}, Tr("No matching rule - the next attempt will ask"));
}


void
Engine::Mutate(const std::function<void(Store&)>& change)
{
	Answers answers;
	Store::Snapshot snapshot;
	std::shared_ptr<const RuleSet> before, after;
	bool filtering;
	{
		std::lock_guard<std::mutex> _(fLock);
		before = fRules;
		change(fStore);
		_Rebuild();
		_Reevaluate(answers);
		_RefreshHistory();
		snapshot = fStore.TakeSnapshot();
		after = fRules;
		filtering = fStore.settings.filterEnabled;
	}
	fStore.Write(snapshot);
	_Send(answers);
	if (filtering && hooks.rulesApplied)
		hooks.rulesApplied(before, after);
	if (hooks.rulesChanged)
		hooks.rulesChanged();
	if (hooks.alertsChanged)
		hooks.alertsChanged();
}


void
Engine::Resolve(int64_t alertId, bool allow, const std::optional<Rule>& rule)
{
	Answers answers;
	std::optional<Store::Snapshot> snapshot;
	std::shared_ptr<const RuleSet> before, after;
	bool filtering;
	{
		std::lock_guard<std::mutex> _(fLock);
		before = fRules;
		std::optional<Rule> standing;
		if (rule) {
			// A rule of the same kind (only another remote)? Then the new
			// remote goes there instead of a new rule per alert; rules that
			// became redundant go.
			standing = RuleCleanup::Absorb(fStore.rules, *rule);
			_Rebuild();
		}
		auto alert = std::find_if(fAlerts.begin(), fAlerts.end(),
			[&](const PendingAlert& a) { return a.id == alertId; });
		if (alert != fAlerts.end()) {
			PendingAlert copy = *alert;
			_Finish(copy, allow, standing ? standing->Describe()
				: Tr("One-time decision"), answers);
		}
		if (rule) {
			_Reevaluate(answers);
			_RefreshHistory();
			snapshot = fStore.TakeSnapshot();
		}
		after = fRules;
		filtering = fStore.settings.filterEnabled;
	}
	if (snapshot)
		fStore.Write(*snapshot);
	_Send(answers);
	if (rule && filtering && hooks.rulesApplied)
		hooks.rulesApplied(before, after);
	if (rule && hooks.rulesChanged)
		hooks.rulesChanged();
	if (hooks.alertsChanged)
		hooks.alertsChanged();
}


void
Engine::SetDnsServers(const std::vector<IpKey>& servers,
	const std::vector<IpKey>& own)
{
	std::unordered_set<IpKey, IpKeyHash> all(servers.begin(), servers.end());
	Answers answers;
	{
		std::lock_guard<std::mutex> _(fLock);
		if (all.empty() && fDnsServers)
			return;
		bool localResolver = false;
		for (const IpKey& a : all) {
			localResolver |= a.IsLoopback()
				|| std::find(own.begin(), own.end(), a) != own.end();
		}
		{
			std::lock_guard<std::mutex> dnsLock(fDnsLock);
			if (localResolver)
				fDnsAnswerSources.reset();
			else
				fDnsAnswerSources = all;
		}
		if (fDnsServers && *fDnsServers == all)
			return;
		fDnsServers = all;
		_Rebuild();
		_Reevaluate(answers);
		_RefreshHistory();
	}
	_Send(answers);
	if (hooks.alertsChanged)
		hooks.alertsChanged();
}


void
Engine::DnsQuerySent(const IpKey& server, uint16_t localPort,
	const uint8_t* message, size_t length)
{
	uint16_t id;
	if (!DnsReader::QueryId(message, length, id))
		return;
	const Time now = fNow();
	bool unknown = false;
	{
		std::lock_guard<std::mutex> _(fDnsLock);
		if (fDnsQueries.size() >= kMaxDnsQueries) {
			for (auto it = fDnsQueries.begin(); it != fDnsQueries.end();) {
				if (it->second <= now)
					it = fDnsQueries.erase(it);
				else
					++it;
			}
			// Still full (a flood): push out the oldest, not all - else a
			// program could wash away the system's queries and with them
			// host names (and blocklists).
			if (fDnsQueries.size() >= kMaxDnsQueries) {
				std::vector<std::pair<Time, std::tuple<IpKey, uint16_t, uint16_t>>> byAge;
				for (const auto& q : fDnsQueries)
					byAge.push_back({q.second, q.first});
				std::sort(byAge.begin(), byAge.end());
				for (size_t i = 0; i < kMaxDnsQueries / 4; i++)
					fDnsQueries.erase(byAge[i].second);
			}
		}
		fDnsQueries[{server, localPort, id}] = now + kDnsQueryTtl;
	}
	{
		std::lock_guard<std::mutex> _(fLock);
		unknown = fDnsServers && fDnsServers->count(server) == 0;
	}
	if (unknown && hooks.unknownDnsServer)
		hooks.unknownDnsServer();
}


void
Engine::DnsAnswerReceived(const IpKey& server, uint16_t localPort,
	const uint8_t* message, size_t length)
{
	// Only from one of the system's DNS servers and only as the answer to an
	// observed query - else any program (through a DNS server of its own) or
	// anyone on the network could give an address a false name.
	if (length < 12)
		return;
	const uint16_t id = (uint16_t)(message[0] << 8 | message[1]);
	{
		std::lock_guard<std::mutex> _(fDnsLock);
		if (fDnsAnswerSources && fDnsAnswerSources->count(server) == 0)
			return;
		auto found = fDnsQueries.find({server, localPort, id});
		if (found == fDnsQueries.end())
			return;
		const bool fresh = found->second > fNow();
		fDnsQueries.erase(found);
		if (!fresh)
			return;
	}
	std::string name;
	std::vector<IpKey> addresses;
	if (DnsReader::ParseResponse(message, length, name, addresses))
		fHosts.Add(name, addresses);
}


bool
Engine::_Prune(Time now)
{
	if (now - fLastPrune < 5)
		return false;
	fLastPrune = now;
	for (auto it = fRecent.begin(); it != fRecent.end();) {
		if (it->second.expires <= now || it->second.generation != fGeneration)
			it = fRecent.erase(it);
		else
			++it;
	}
	const size_t count = fStore.rules.size();
	fStore.rules.erase(std::remove_if(fStore.rules.begin(), fStore.rules.end(),
		[&](const Rule& r) {
			return (r.lifetime == LifetimeKind::Timed && r.expires && *r.expires <= now)
				|| (r.lifetime == LifetimeKind::UntilRestart && r.bootId != fBootId)
				|| (r.lifetime == LifetimeKind::UntilQuit && hooks.isAlive
					&& !hooks.isAlive(r.quitTeam));
		}), fStore.rules.end());
	if (fStore.rules.size() == count)
		return false;
	_Rebuild();
	_RefreshHistory();
	return true;
}


void
Engine::Tick()
{
	Store::Snapshot snapshot;
	std::shared_ptr<const RuleSet> before, after;
	bool filtering;
	bool expired = false;
	{
		std::lock_guard<std::mutex> _(fLock);
		const Time now = fNow();
		// the kernel has denied everything these held: close them, so no
		// window waits for an answer that can't change anything
		for (auto it = fAlerts.begin(); it != fAlerts.end();) {
			if (now - it->lastRequest >= kRequestTimeout) {
				fHistory.Add(it->connection, false,
					Tr("No answer in time - denied"), now);
				it = fAlerts.erase(it);
				expired = true;
			} else
				++it;
		}
	}
	if (expired && hooks.alertsChanged)
		hooks.alertsChanged();
	{
		std::lock_guard<std::mutex> _(fLock);
		before = fRules;
		if (!_Prune(fNow()))
			return;
		snapshot = fStore.TakeSnapshot();
		after = fRules;
		filtering = fStore.settings.filterEnabled;
	}
	fStore.Write(snapshot);
	if (filtering && hooks.rulesApplied)
		hooks.rulesApplied(before, after);
	if (hooks.rulesChanged)
		hooks.rulesChanged();
}


void
Engine::ReleaseAll()
{
	Answers answers;
	{
		std::lock_guard<std::mutex> _(fLock);
		std::vector<PendingAlert> alerts = fAlerts;
		for (PendingAlert& alert : alerts)
			_Finish(alert, true, Tr("Filter stopped"), answers);
	}
	_Send(answers);
	if (hooks.alertsChanged)
		hooks.alertsChanged();
}

}	// namespace ps
