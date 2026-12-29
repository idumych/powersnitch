#include "Server.h"

#include <MessageRunner.h>
#include <Roster.h>

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <fstream>
#include <sstream>
#include <thread>

#include "LsRules.h"
#include "Protocol.h"
#include "RuleSet.h"
#include "Wire.h"

using namespace ps;

enum {
	kMsgTick			= 'tick',
	kMsgAlertsChanged	= 'alch',
	kMsgRulesChanged	= 'ruch',
	kMsgDnsRecheck		= 'dnsr'
};

static const int64 kDayMs = 86400000LL;
static const char* const kCurl = "/boot/system/bin/curl";
// how long the kernel keeps an alert's answer: one-time answers the engine
// keeps itself and gives again when asked (Decide()'s keep); answers with a
// rule are flushed anyway, as the rules change
static const uint32 kAlertAnswerSeconds = 10;


static int64
now_ms()
{
	return system_time() / 1000;
}


static IpKey
key_of(const sockaddr_storage& address)
{
	IpKey key;
	if (address.ss_family == AF_INET) {
		key = IpKey::FromV4(ntohl(((const sockaddr_in&)address).sin_addr.s_addr));
	} else if (address.ss_family == AF_INET6) {
		key = IpKey::FromV6Bytes(((const sockaddr_in6&)address).sin6_addr.s6_addr);
	}
	return key;
}


static uint16
port_of(const sockaddr_storage& address)
{
	if (address.ss_family == AF_INET)
		return ntohs(((const sockaddr_in&)address).sin_port);
	if (address.ss_family == AF_INET6)
		return ntohs(((const sockaddr_in6&)address).sin6_port);
	return 0;
}


Server::Server()
	:
	BApplication(kServerSignature),
	fFilterStatus(PS_FILTER_UNAVAILABLE),
	fStopping(false),
	fTicker(NULL),
	fTicks(0),
	fDnsChanged(0),
	fDnsRecheck(true),
	fHistoryVersion(-1),
	fAlertsPending(false),
	fPlaceMissingSince(-1),
	fLastWatch(-1)
{
	openlog("powersnitch_server", LOG_PID, LOG_DAEMON);
}


Server::~Server()
{
	delete fTicker;
	_StopDownloads();
	fFilter.Stop();
	if (fEngine)
		fEngine->ReleaseAll();
	closelog();
}


void
Server::ReadyToRun()
{
	_StartEngine();
	BMessage tick(kMsgTick);
	fTicker = new BMessageRunner(BMessenger(this), &tick, 1000000);
}


bool
Server::QuitRequested()
{
	// without the server nothing is filtered; held connections go through
	fFilter.Stop();
	_StopDownloads();
	return true;
}


/*!	The download threads use the engine and the store: end them before those
	go. Their curl is killed, so this takes no longer than the thread needs
	to notice.
*/
void
Server::_StopDownloads()
{
	std::vector<std::thread> downloads;
	{
		std::lock_guard<std::mutex> _(fLock);
		fStopping = true;
		for (team_id team : fHelpers)
			kill_team(team);
		downloads.swap(fDownloads);
	}
	for (std::thread& t : downloads)
		t.join();
}


void
Server::_StartEngine()
{
	fBootId = SystemInfo::BootId();
	std::string error;
	if (!fStore.Load(SystemInfo::SettingsDirectory(), &error))
		syslog(LOG_WARNING, "%s", error.c_str());
	FactoryRules::Ensure(fStore);
	fStore.Save();

	fEngine.reset(new Engine(fStore, fBootId));
	fEngine->selfPath = SystemInfo::OwnPath();
	Engine::Hooks& hooks = fEngine->hooks;
	hooks.answer = [this](uint32_t id, bool allow) {
		fFilter.Verdict(id, allow, kAlertAnswerSeconds);
	};
	hooks.isAlive = [](int32_t team) { return TeamPaths::IsAlive(team); };
	hooks.alertsChanged = [this] {
		if (!fAlertsPending.exchange(true))
			PostMessage(kMsgAlertsChanged);
	};
	hooks.rulesChanged = [this] { PostMessage(kMsgRulesChanged); };
	hooks.unknownDnsServer = [this] { PostMessage(kMsgDnsRecheck); };
	hooks.rulesApplied = [this](std::shared_ptr<const RuleSet> before,
			std::shared_ptr<const RuleSet> after) {
		_RulesApplied(before, after);
	};
	_CheckDnsServers(true);

	status_t status = fFilter.Start(
		[this](const net_policy_question& q) { _OnQuestion(q); },
		[this](const net_policy_dns& d, const uint8* data, size_t length) {
			_OnDns(d, data, length);
		});
	fFilterStatus = status == B_OK ? PS_FILTER_ACTIVE
		: status == B_BUSY ? PS_FILTER_TAKEN : PS_FILTER_UNAVAILABLE;
	if (status != B_OK) {
		syslog(LOG_ERR, "connection filter not available: %s", strerror(status));
	} else
		syslog(LOG_INFO, "connection filter active");
}


void
Server::_OnQuestion(const net_policy_question& q)
{
	{
		std::lock_guard<std::mutex> _(fLock);
		if (fHelpers.count(q.team) > 0) {
			fFilter.Verdict(q.serial, true, 0);
			return;
		}
	}
	Request request;
	request.id = q.serial;
	request.team = q.team;
	request.processPath = TeamPaths::Path(q.team);
	request.direction = q.direction == NET_POLICY_INBOUND
		? Direction::Incoming : Direction::Outgoing;
	request.protocol = q.protocol == IPPROTO_TCP ? Proto::Tcp : Proto::Udp;
	request.remote = key_of(q.peer);
	request.remotePort = port_of(q.peer);
	request.localPort = port_of(q.local);
	Time keep;
	switch (fEngine->Decide(request, &keep)) {
		case Answer::Allow:
			fFilter.Verdict(q.serial, true, (uint32)keep);
			break;
		case Answer::Deny:
			fFilter.Verdict(q.serial, false, (uint32)keep);
			break;
		case Answer::Held:
			break;	// answered through hooks.answer
	}
}


/*!	The kernel passes on DNS answers only, from servers the program was
	allowed to send to, not the queries. An answer repeats its query: its
	header without the answer bit stands for the query the engine wants to
	have seen.
*/
void
Server::_OnDns(const net_policy_dns& dns, const uint8* data, size_t length)
{
	uint8 query[12];
	if (length < sizeof(query))
		return;
	memcpy(query, data, sizeof(query));
	query[2] &= ~0x80;
	const IpKey server = key_of(dns.server);
	fEngine->DnsQuerySent(server, 0, query, sizeof(query));
	fEngine->DnsAnswerReceived(server, 0, data, length);
}


/*!	The filter only sees new connections: cut established ones that the
	changed rules now deny, and make the kernel ask again about datagram
	destinations it had an answer cached for.
*/
void
Server::_RulesApplied(std::shared_ptr<const RuleSet> before,
	std::shared_ptr<const RuleSet> after)
{
	fFilter.Flush();
	const Time now = (Time)time(NULL);
	for (const LiveSocket& s : SystemInfo::LiveSockets()) {
		Connection c;
		c.processPath = TeamPaths::Path(s.team);
		if (c.processPath.empty() || c.processPath == fEngine->selfPath)
			continue;
		c.team = s.team;
		c.direction = s.incoming ? Direction::Incoming : Direction::Outgoing;
		c.protocol = s.type == SOCK_STREAM ? Proto::Tcp : Proto::Udp;
		c.remote = s.remote;
		c.port = s.incoming ? s.localPort : s.remotePort;
		c.hostnames = fEngine->Hosts().Lookup(s.remote);
		const Decision was = before->Evaluate(c, now);
		const Decision is = after->Evaluate(c, now);
		if (is.action == RuleAction::Deny && was.action != RuleAction::Deny) {
			int32 count = fFilter.Abort(s.team, s.peer);
			syslog(LOG_INFO, "cut %d connection(s) of %s to %s: %s", (int)count,
				c.processPath.c_str(), c.Host().c_str(), is.Reason().c_str());
		}
	}
}


//	#pragma mark - periodic work


void
Server::_Tick()
{
	fTicks++;
	if (fEngine->History().Version() != fHistoryVersion) {
		fHistoryVersion = fEngine->History().Version();
		BMessage changed(PS_HISTORY_CHANGED);
		_Broadcast(&changed);
	}
	if (fTicks % 5 != 0)
		return;
	fEngine->Tick();
	_CheckDnsServers(false);
	_WatchNetworks();
	if (fTicks % 600 == 0)
		_UpdateDueBlocklists();
}


void
Server::_CheckDnsServers(bool force)
{
	const time_t changed = SystemInfo::DnsServersChanged();
	if (!force && !fDnsRecheck && changed == fDnsChanged)
		return;
	fDnsChanged = changed;
	fDnsRecheck = false;
	fEngine->SetDnsServers(SystemInfo::DnsServers(), SystemInfo::OwnAddresses());
}


// As SnitchBox's watcher: only networks connected for a while count; the
// place may be missing for PlaceGrace before that counts as a change.
void
Server::_WatchNetworks()
{
	std::vector<ConnectedNetwork> all = SystemInfo::ConnectedNetworks();
	const int64 now = now_ms();
	std::vector<ConnectedNetwork> connected = fStable.Update(all, now).first;
	bool networksChanged;
	{
		std::lock_guard<std::mutex> _(fLock);
		networksChanged = connected.size() != fNetworks.size()
			|| !std::equal(connected.begin(), connected.end(), fNetworks.begin(),
				[](const ConnectedNetwork& a, const ConnectedNetwork& b) {
					return a.id == b.id && a.name == b.name;
				});
		fNetworks = connected;
	}
	// the app shows them (Settings: profile per network)
	if (networksChanged)
		PostMessage(kMsgRulesChanged);
	const bool placeConnected = fEngine->Read<bool>([&](const Store& s) {
		return NetworkProfiles::PlaceConnected(all, s.settings);
	});
	// no check for long: the computer slept, the grace period starts anew
	if (fLastWatch >= 0 && now - fLastWatch > 70000 && fPlaceMissingSince >= 0)
		fPlaceMissingSince = now;
	fLastWatch = now;
	if (placeConnected)
		fPlaceMissingSince = -1;
	else if (fPlaceMissingSince < 0)
		fPlaceMissingSince = now;
	const bool placeGone = fPlaceMissingSince >= 0
		&& now - fPlaceMissingSince >= NetworkProfiles::kPlaceGraceMs;
	const bool changes = fEngine->Read<bool>([&](const Store& s) {
		return NetworkProfiles::Observe(connected, s.settings, placeGone).has_value();
	});
	if (!changes)
		return;
	std::string log;
	fEngine->Mutate([&](Store& s) {
		auto seen = NetworkProfiles::Observe(connected, s.settings, placeGone);
		if (!seen)
			return;
		s.settings.networkPlace = seen->place;
		s.settings.networkExtras = seen->extras;
		if (!seen->changed)
			return;
		ProfileChoice choice = NetworkProfiles::Choose(connected, s.settings);
		if (!choice.doSwitch || s.settings.activeProfile == choice.profile)
			return;
		s.settings.activeProfile = choice.profile;
		log = "profile \"" + choice.profile.value_or("(none)") + "\" for network \""
			+ choice.network + "\"";
	});
	if (!log.empty())
		syslog(LOG_INFO, "%s", log.c_str());
}


//	#pragma mark - blocklists


void
Server::_UpdateDueBlocklists()
{
	const Time now = (Time)time(NULL);
	std::vector<std::string> due = fEngine->Read<std::vector<std::string>>(
		[&](const Store& s) {
			std::vector<std::string> ids;
			if (!s.settings.blocklistAutoUpdate)
				return ids;
			for (const Blocklist& b : s.blocklists) {
				if (b.enabled && !b.url.empty()
					&& (!b.updated || now - *b.updated >= kDayMs / 1000))
					ids.push_back(b.id);
			}
			return ids;
		});
	for (const std::string& id : due)
		_UpdateBlocklist(id);
}


/*!	Downloads a list with curl on a thread of its own. The download is the
	server's own doing, so curl's team is allowed without asking.
*/
void
Server::_UpdateBlocklist(const std::string& id)
{
	std::string url = fEngine->Read<std::string>([&](const Store& s) {
		for (const Blocklist& b : s.blocklists) {
			if (b.id == id)
				return b.url;
		}
		return std::string();
	});
	if (url.empty())
		return;
	std::lock_guard<std::mutex> lock(fLock);
	if (fStopping || !fUpdating.insert(id).second)
		return;
	fDownloads.emplace_back([this, id, url] {
		std::string error;
		const std::string file = fStore.directory + "/blocklists/" + id + ".download";
		const char* args[] = {kCurl, "-fsSL", "--max-time", "90", "--max-filesize",
			"60000000", "--proto", "=https,http", "-o", file.c_str(), url.c_str(),
			NULL};
		mkdir((fStore.directory + "/blocklists").c_str(), 0700);
		extern char** environ;
		thread_id curl = load_image(11, args, (const char**)environ);
		if (curl < 0)
			error = "curl could not be started";
		else {
			{
				std::lock_guard<std::mutex> _(fLock);
				fHelpers.insert(curl);	// the team id is the main thread's id
				if (fStopping)
					kill_team(curl);
			}
			resume_thread(curl);
			status_t exitCode = B_ERROR;
			wait_for_thread(curl, &exitCode);
			{
				std::lock_guard<std::mutex> _(fLock);
				fHelpers.erase(curl);
			}
			if (exitCode != 0)
				error = "the download failed (curl exit code " + std::to_string(exitCode) + ")";
		}
		if (error.empty()) {
			std::ifstream in(file, std::ios::binary);
			std::stringstream text;
			text << in.rdbuf();
			try {
				LsRules::Document doc = LsRules::Parse(text.str());
				if (doc.denied.empty())
					error = "the file contains no entries";
				else {
					auto domains = std::make_shared<Blocklist::DomainSet>(
						std::move(doc.denied));
					Blocklist saved;
					fEngine->Mutate([&](Store& s) {
						for (Blocklist& b : s.blocklists) {
							if (b.id != id)
								continue;
							b.domains = domains;
							b.count = (int)domains->size();
							b.updated = (Time)time(NULL);
							if (b.name.empty()) {
								// like SnitchBox: the list's own name, else
								// the host it comes from
								std::string host = url.substr(url.find("://") + 3);
								host = host.substr(0, host.find_first_of("/?#:"));
								b.name = doc.name.empty() ? host : doc.name;
							}
							saved = b;
						}
					});
					if (saved.id == id)
						fStore.SaveBlocklist(saved);
				}
			} catch (const std::exception& e) {
				error = e.what();
			}
		}
		unlink(file.c_str());
		{
			std::lock_guard<std::mutex> _(fLock);
			fUpdating.erase(id);
		}
		if (!error.empty())
			syslog(LOG_WARNING, "blocklist %s: %s", url.c_str(), error.c_str());
		BMessage result(PS_BLOCKLIST_RESULT);
		result.AddString("id", id.c_str());
		if (!error.empty())
			result.AddString("error", error.c_str());
		_Broadcast(&result);
	});
}


//	#pragma mark - clients


void
Server::_Reply(BMessage* request, status_t status, BMessage* reply)
{
	BMessage empty(B_REPLY);
	if (reply == NULL)
		reply = &empty;
	reply->AddInt32("status", status);
	request->SendReply(reply);
}


BMessage
Server::_State()
{
	Json state = Json::MakeObject();
	state.Set("store", fEngine->Read<Json>([](const Store& s) { return s.ToJson(); }));
	state.Set("alerts", Wire::FromAlerts(fEngine->Alerts()));
	state.Set("filter", (int)fFilterStatus);
	state.Set("bootId", fBootId);
	Json networks = Json::MakeArray();
	{
		std::lock_guard<std::mutex> _(fLock);
		for (const ConnectedNetwork& n : fNetworks) {
			Json j = Json::MakeObject();
			j.Set("id", n.id);
			j.Set("name", n.name);
			networks.Append(j);
		}
	}
	state.Set("networks", networks);
	BMessage reply(PS_STATE);
	reply.AddString("json", state.Write().c_str());
	return reply;
}


void
Server::_Broadcast(BMessage* message)
{
	std::set<BMessenger> subscribers;
	{
		std::lock_guard<std::mutex> _(fLock);
		subscribers = fSubscribers;
	}
	for (const BMessenger& m : subscribers) {
		if (m.SendMessage(message, (BHandler*)NULL, 1000000) == B_BAD_PORT_ID) {
			std::lock_guard<std::mutex> _(fLock);
			fSubscribers.erase(m);
		}
	}
}


void
Server::_BroadcastAlerts()
{
	std::vector<PendingAlert> alerts = fEngine->Alerts();
	bool anyone;
	{
		std::lock_guard<std::mutex> _(fLock);
		for (auto it = fSubscribers.begin(); it != fSubscribers.end();)
			it = it->IsValid() ? std::next(it) : fSubscribers.erase(it);
		anyone = !fSubscribers.empty();
	}
	// someone has to answer: start the app (it subscribes when it runs)
	if (!alerts.empty() && !anyone && !be_roster->IsRunning(kAppSignature)) {
		const char* args[] = {"--alerts"};
		be_roster->Launch(kAppSignature, 1, (char**)args);
	}
	BMessage message(PS_ALERTS_CHANGED);
	message.AddString("json", Wire::FromAlerts(alerts).Write().c_str());
	_Broadcast(&message);
}


void
Server::MessageReceived(BMessage* message)
{
	switch (message->what) {
		case kMsgTick:
			_Tick();
			return;
		case kMsgAlertsChanged:
			fAlertsPending = false;
			_BroadcastAlerts();
			return;
		case kMsgRulesChanged:
		{
			BMessage changed(PS_RULES_CHANGED);
			_Broadcast(&changed);
			return;
		}
		case kMsgDnsRecheck:
			fDnsRecheck = true;
			return;

		case PS_SUBSCRIBE:
		case PS_UNSUBSCRIBE:
		{
			BMessenger messenger;
			if (message->FindMessenger("messenger", &messenger) != B_OK) {
				_Reply(message, B_BAD_VALUE);
				return;
			}
			{
				std::lock_guard<std::mutex> _(fLock);
				if (message->what == PS_SUBSCRIBE)
					fSubscribers.insert(messenger);
				else
					fSubscribers.erase(messenger);
			}
			BMessage state = _State();
			_Reply(message, B_OK, &state);
			return;
		}

		case PS_GET_STATE:
		{
			BMessage state = _State();
			_Reply(message, B_OK, &state);
			return;
		}

		case PS_GET_HISTORY:
		{
			BMessage reply(PS_HISTORY);
			reply.AddString("json",
				Wire::FromHistory(fEngine->History().Snapshot()).Write().c_str());
			reply.AddInt64("version", fEngine->History().Version());
			_Reply(message, B_OK, &reply);
			return;
		}

		case PS_CLEAR_HISTORY:
			fEngine->History().Clear();
			_Reply(message, B_OK);
			return;

		case PS_RESOLVE:
		{
			int64 alertId;
			bool allow;
			int32 scope, lifetime;
			if (message->FindInt64("alert", &alertId) != B_OK
				|| message->FindBool("allow", &allow) != B_OK
				|| message->FindInt32("scope", &scope) != B_OK
				|| message->FindInt32("lifetime", &lifetime) != B_OK
				|| scope < 0 || scope > (int32)AlertScope::DomainAndPort
				|| lifetime < 0 || lifetime > (int32)AlertLifetime::Forever) {
				_Reply(message, B_BAD_VALUE);
				return;
			}
			std::optional<Rule> rule;
			bool found = false;
			for (const PendingAlert& a : fEngine->Alerts()) {
				if (a.id != alertId)
					continue;
				found = true;
				rule = AlertRules::Create(a.connection, allow, (AlertScope)scope,
					(AlertLifetime)lifetime, fBootId, std::nullopt, (Time)time(NULL));
			}
			if (!found) {
				// answered meanwhile (a rule, or the kernel's timeout)
				_Reply(message, B_ENTRY_NOT_FOUND);
				return;
			}
			fEngine->Resolve(alertId, allow, rule);
			_Reply(message, B_OK);
			return;
		}

		case PS_SET_RULES:
		{
			const char* json;
			if (message->FindString("json", &json) != B_OK) {
				_Reply(message, B_BAD_VALUE);
				return;
			}
			std::vector<Rule> rules;
			try {
				rules = Wire::ToRules(Json::Parse(json));
			} catch (const JsonError&) {
				_Reply(message, B_BAD_DATA);
				return;
			}
			fEngine->Mutate([&](Store& s) {
				// factory rules can be disabled, not deleted; a restored one
				// (new id, same connections) replaces its old copy
				for (const Rule& old : s.rules) {
					if (!old.factory)
						continue;
					bool kept = false;
					for (const Rule& r : rules) {
						kept |= r.id == old.id
							|| (r.factory && r.process == old.process
								&& r.remote == old.remote && r.ports == old.ports
								&& r.protocol == old.protocol
								&& r.direction == old.direction);
					}
					if (!kept)
						rules.insert(rules.begin(), old);
				}
				s.rules = rules;
			});
			_Reply(message, B_OK);
			return;
		}

		case PS_SET_SETTINGS:
		{
			const char* json;
			if (message->FindString("json", &json) != B_OK) {
				_Reply(message, B_BAD_VALUE);
				return;
			}
			Settings wanted;
			try {
				wanted = SettingsFromJson(Json::Parse(json));
			} catch (const JsonError&) {
				_Reply(message, B_BAD_DATA);
				return;
			}
			std::vector<ConnectedNetwork> networks;
			{
				std::lock_guard<std::mutex> _(fLock);
				networks = fNetworks;
			}
			fEngine->Mutate([&](Store& s) {
				// binding changes switch the profile only where they matter;
				// the remembered place and the factory state stay the
				// server's
				NetworkProfiles::ChangeBindings(networks, s.settings,
					[&](Settings& t) {
						Settings next = wanted;
						next.networkPlace = t.networkPlace;
						next.networkExtras = t.networkExtras;
						next.factoryRulesCreated = t.factoryRulesCreated;
						next.factoryRulesVersion = t.factoryRulesVersion;
						next.activeProfile = t.activeProfile;
						t = next;
					});
				// a deleted active profile
				if (s.settings.activeProfile
					&& !s.settings.HasProfile(*s.settings.activeProfile))
					s.settings.activeProfile.reset();
			});
			_Reply(message, B_OK);
			return;
		}

		case PS_CHOOSE_PROFILE:
		{
			const char* name;
			std::optional<std::string> profile;
			if (message->FindString("profile", &name) == B_OK)
				profile = name;
			std::vector<ConnectedNetwork> networks;
			{
				std::lock_guard<std::mutex> _(fLock);
				networks = fNetworks;
			}
			fEngine->Mutate([&](Store& s) {
				if (!profile || s.settings.HasProfile(*profile))
					NetworkProfiles::ChooseByHand(networks, s.settings, profile);
			});
			_Reply(message, B_OK);
			return;
		}

		case PS_IMPORT_LSRULES:
		{
			const char* content;
			if (message->FindString("content", &content) != B_OK) {
				_Reply(message, B_BAD_VALUE);
				return;
			}
			LsRules::Document doc;
			try {
				doc = LsRules::Parse(content);
			} catch (const JsonError&) {
				_Reply(message, B_BAD_DATA);
				return;
			}
			Blocklist list;
			if (!doc.denied.empty()) {
				list.name = doc.name.empty() ? "Imported" : doc.name;
				list.count = (int)doc.denied.size();
				list.updated = (Time)time(NULL);
				list.domains = std::make_shared<Blocklist::DomainSet>(doc.denied);
				fStore.SaveBlocklist(list);
			}
			fEngine->Mutate([&](Store& s) {
				for (Rule& r : doc.rules) {
					r.created = (Time)time(NULL);
					s.rules.push_back(r);
				}
				if (!doc.denied.empty())
					s.blocklists.push_back(list);
			});
			BMessage reply(B_REPLY);
			reply.AddInt32("rules", (int32)doc.rules.size());
			reply.AddInt32("denied", (int32)doc.denied.size());
			_Reply(message, B_OK, &reply);
			return;
		}

		case PS_EXPORT_LSRULES:
		{
			std::vector<Rule> rules = fEngine->Read<std::vector<Rule>>(
				[](const Store& s) {
					std::vector<Rule> own;
					for (const Rule& r : s.rules) {
						if (!r.factory)
							own.push_back(r);
					}
					return own;
				});
			BMessage reply(B_REPLY);
			reply.AddString("content", LsRules::Export("PowerSnitch", rules).c_str());
			_Reply(message, B_OK, &reply);
			return;
		}

		case PS_ADD_BLOCKLIST:
		{
			const char* url;
			if (message->FindString("url", &url) != B_OK
				|| (strncmp(url, "https://", 8) != 0 && strncmp(url, "http://", 7) != 0)) {
				_Reply(message, B_BAD_VALUE);
				return;
			}
			Blocklist list;
			list.url = url;
			const char* name;
			if (message->FindString("name", &name) == B_OK)
				list.name = name;
			fEngine->Mutate([&](Store& s) { s.blocklists.push_back(list); });
			_UpdateBlocklist(list.id);
			BMessage reply(B_REPLY);
			reply.AddString("id", list.id.c_str());
			_Reply(message, B_OK, &reply);
			return;
		}

		case PS_REMOVE_BLOCKLIST:
		case PS_ENABLE_BLOCKLIST:
		{
			const char* id;
			if (message->FindString("id", &id) != B_OK) {
				_Reply(message, B_BAD_VALUE);
				return;
			}
			const bool remove = message->what == PS_REMOVE_BLOCKLIST;
			const bool enabled = message->GetBool("enabled", true);
			Blocklist removed;
			fEngine->Mutate([&](Store& s) {
				for (auto it = s.blocklists.begin(); it != s.blocklists.end(); ++it) {
					if (it->id != id)
						continue;
					if (remove) {
						removed = *it;
						s.blocklists.erase(it);
					} else
						it->enabled = enabled;
					break;
				}
			});
			if (remove && removed.id == id)
				fStore.DeleteBlocklistFile(removed);
			_Reply(message, B_OK);
			return;
		}

		case PS_UPDATE_BLOCKLISTS:
		{
			std::vector<std::string> ids = fEngine->Read<std::vector<std::string>>(
				[](const Store& s) {
					std::vector<std::string> list;
					for (const Blocklist& b : s.blocklists) {
						if (!b.url.empty())
							list.push_back(b.id);
					}
					return list;
				});
			for (const std::string& id : ids)
				_UpdateBlocklist(id);
			_Reply(message, B_OK);
			return;
		}
	}
	BApplication::MessageReceived(message);
}


int
main()
{
	Server server;
	server.Run();
	return 0;
}
