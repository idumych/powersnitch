/*
 * pscli — talks to powersnitch_server (src/common/Protocol.h), for tests and
 * scripts.
 *
 *   pscli state                    the server's state as JSON
 *   pscli alerts                   open alerts, one per line
 *   pscli watch                    print notifications until killed
 *   pscli resolve ID allow|deny [SCOPE [LIFETIME]]
 *                                  SCOPE: any port host host-port domain domain-port
 *                                  LIFETIME: once quit restart 10m 2h 1d 7d 30d forever
 *   pscli history                  Network Monitor rows, one per line
 *   pscli rules                    all rules as JSON
 *   pscli add-rule JSON            append a rule (Rule JSON as in config.json)
 *   pscli remove-rules TEXT        remove own rules whose process contains TEXT
 *   pscli restore-factory          fresh factory rules, as the app's button
 *   pscli mode alert|allow|deny    operation mode
 *   pscli filter on|off
 *   pscli profiles NAME...         set the profile list
 *   pscli profile [NAME]           choose a profile by hand (none without NAME)
 *   pscli import FILE | export
 *   pscli blocklist add URL | update | remove ID
 */

#include <Application.h>
#include <Messenger.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "Json.h"
#include "Model.h"
#include "Protocol.h"
#include "RuleSet.h"
#include "Wire.h"

using namespace ps;


static BMessenger
server()
{
	BMessenger messenger(kServerSignature);
	if (!messenger.IsValid()) {
		fprintf(stderr, "powersnitch_server isn't running\n");
		exit(1);
	}
	return messenger;
}


static BMessage
ask(BMessage& request)
{
	BMessage reply;
	if (server().SendMessage(&request, &reply, 5000000, 5000000) != B_OK) {
		fprintf(stderr, "no reply from powersnitch_server\n");
		exit(1);
	}
	status_t status = reply.GetInt32("status", B_ERROR);
	if (status != B_OK) {
		fprintf(stderr, "error: %s\n", strerror(status));
		exit(1);
	}
	return reply;
}


static Json
state()
{
	BMessage request(PS_GET_STATE);
	BMessage reply = ask(request);
	return Json::Parse(reply.GetString("json", "{}"));
}


static std::string
describe(const Connection& c)
{
	const char* proto = c.protocol == Proto::Tcp ? "tcp" : "udp";
	return std::string(c.direction == Direction::Outgoing ? "out " : "in ") + proto
		+ " " + c.processPath + " team " + std::to_string(c.team) + " -> "
		+ c.Host() + " (" + c.remote.ToString() + ") port " + std::to_string(c.port);
}


static void
print_alerts(const Json& json)
{
	for (const PendingAlert& a : Wire::ToAlerts(json)) {
		printf("alert %lld: %s, %zu waiting\n", (long long)a.id,
			describe(a.connection).c_str(), a.requests.size());
	}
	fflush(stdout);
}


static int
index_of(const char* word, const std::vector<const char*>& words)
{
	for (size_t i = 0; i < words.size(); i++) {
		if (strcmp(word, words[i]) == 0)
			return (int)i;
	}
	fprintf(stderr, "unknown: %s\n", word);
	exit(2);
}


static void
set_settings(const std::function<void(Settings&)>& change)
{
	Settings s = SettingsFromJson(state()["store"]["Settings"]);
	change(s);
	BMessage request(PS_SET_SETTINGS);
	request.AddString("json", SettingsToJson(s).Write().c_str());
	ask(request);
}


static void
set_rules(const std::function<void(std::vector<Rule>&)>& change)
{
	std::vector<Rule> rules = Wire::ToRules(state()["store"]["Rules"]);
	change(rules);
	BMessage request(PS_SET_RULES);
	request.AddString("json", Wire::FromRules(rules).Write().c_str());
	ask(request);
}


class Watcher : public BApplication {
public:
	Watcher() : BApplication("application/x-vnd.PowerSnitch-pscli") {}

	void ReadyToRun() override
	{
		BMessage request(PS_SUBSCRIBE);
		request.AddMessenger("messenger", BMessenger(this));
		BMessage reply = ask(request);
		print_alerts(Json::Parse(reply.GetString("json", "{}"))["alerts"]);
		printf("watching\n");
		fflush(stdout);
	}

	void MessageReceived(BMessage* message) override
	{
		switch (message->what) {
			case PS_ALERTS_CHANGED:
				printf("alerts changed\n");
				print_alerts(Json::Parse(message->GetString("json", "[]")));
				break;
			case PS_RULES_CHANGED:
				printf("rules changed\n");
				break;
			case PS_HISTORY_CHANGED:
				printf("history changed\n");
				break;
			case PS_BLOCKLIST_RESULT:
				printf("blocklist %s: %s\n", message->GetString("id", "?"),
					message->GetString("error", "updated"));
				break;
			default:
				BApplication::MessageReceived(message);
				return;
		}
		fflush(stdout);
	}
};


int
main(int argc, char** argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: see the header of pscli.cpp\n");
		return 2;
	}
	const std::string command = argv[1];

	if (command == "watch") {
		Watcher watcher;
		watcher.Run();
		return 0;
	}
	if (command == "state") {
		printf("%s\n", state().Write(2).c_str());
	} else if (command == "alerts") {
		print_alerts(state()["alerts"]);
	} else if (command == "resolve" && argc >= 4) {
		BMessage request(PS_RESOLVE);
		request.AddInt64("alert", atoll(argv[2]));
		request.AddBool("allow", strcmp(argv[3], "allow") == 0);
		request.AddInt32("scope", argc > 4 ? index_of(argv[4],
			{"any", "port", "host", "host-port", "domain", "domain-port"}) : 0);
		request.AddInt32("lifetime", argc > 5 ? index_of(argv[5],
			{"once", "quit", "restart", "10m", "2h", "1d", "7d", "30d", "forever"}) : 0);
		ask(request);
	} else if (command == "history") {
		BMessage request(PS_GET_HISTORY);
		BMessage reply = ask(request);
		for (const ConnectionRecord& r : Wire::ToHistory(
				Json::Parse(reply.GetString("json", "[]")))) {
			const char* verdict = r.pending ? "asking" : !r.allowed ? "no rule"
				: *r.allowed ? "allowed" : "denied";
			printf("%s x%d: %s: %s\n", describe(r.connection).c_str(), r.count,
				verdict, r.reason.c_str());
		}
	} else if (command == "rules") {
		printf("%s\n", state()["store"]["Rules"].Write(2).c_str());
	} else if (command == "add-rule" && argc >= 3) {
		Rule rule;
		if (!Rule::FromJson(Json::Parse(argv[2]), rule)) {
			fprintf(stderr, "not a rule\n");
			return 2;
		}
		set_rules([&](std::vector<Rule>& rules) { rules.push_back(rule); });
	} else if (command == "remove-rules" && argc >= 3) {
		set_rules([&](std::vector<Rule>& rules) {
			std::vector<Rule> kept;
			for (const Rule& r : rules) {
				if (r.factory || r.process.find(argv[2]) == std::string::npos)
					kept.push_back(r);
			}
			rules = kept;
		});
	} else if (command == "restore-factory") {
		set_rules([&](std::vector<Rule>& rules) {
			std::vector<Rule> fresh = FactoryRules::Create();
			for (const Rule& r : rules) {
				if (!r.factory)
					fresh.push_back(r);
			}
			rules = fresh;
		});
	} else if (command == "mode" && argc >= 3) {
		const int mode = index_of(argv[2], {"alert", "allow", "deny"});
		set_settings([&](Settings& s) { s.mode = (OperationMode)mode; });
	} else if (command == "filter" && argc >= 3) {
		const bool on = strcmp(argv[2], "on") == 0;
		set_settings([&](Settings& s) { s.filterEnabled = on; });
	} else if (command == "profiles") {
		set_settings([&](Settings& s) {
			s.profiles.clear();
			for (int i = 2; i < argc; i++)
				s.profiles.push_back(argv[i]);
		});
	} else if (command == "profile") {
		BMessage request(PS_CHOOSE_PROFILE);
		if (argc >= 3)
			request.AddString("profile", argv[2]);
		ask(request);
	} else if (command == "import" && argc >= 3) {
		std::ifstream in(argv[2]);
		std::stringstream text;
		text << in.rdbuf();
		BMessage request(PS_IMPORT_LSRULES);
		request.AddString("content", text.str().c_str());
		BMessage reply = ask(request);
		printf("imported %d rules, %d denied domains\n",
			(int)reply.GetInt32("rules", 0), (int)reply.GetInt32("denied", 0));
	} else if (command == "export") {
		BMessage request(PS_EXPORT_LSRULES);
		printf("%s\n", ask(request).GetString("content", ""));
	} else if (command == "blocklist" && argc >= 3) {
		const std::string what = argv[2];
		BMessage request(what == "add" ? PS_ADD_BLOCKLIST
			: what == "remove" ? PS_REMOVE_BLOCKLIST : PS_UPDATE_BLOCKLISTS);
		if (what == "add" && argc >= 4)
			request.AddString("url", argv[3]);
		if (what == "remove" && argc >= 4)
			request.AddString("id", argv[3]);
		BMessage reply = ask(request);
		if (what == "add")
			printf("%s\n", reply.GetString("id", ""));
	} else {
		fprintf(stderr, "usage: see the header of pscli.cpp\n");
		return 2;
	}
	return 0;
}
