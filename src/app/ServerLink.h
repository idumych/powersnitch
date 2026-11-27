// The app's line to powersnitch_server, and the state it last reported.
#pragma once

#include <Locker.h>
#include <Messenger.h>

#include <string>
#include <vector>

#include "Engine.h"
#include "Model.h"
#include "Profiles.h"

struct AppState {
	ps::Settings settings;
	std::vector<ps::Rule> rules;
	std::vector<ps::Blocklist> blocklists;	// without their domains
	std::vector<ps::PendingAlert> alerts;
	std::vector<ps::ConnectedNetwork> networks;
	std::string bootId;
	int32 filter = -1;	// PS_FILTER_*, -1: no server
};

class ServerLink {
public:
	// Subscribes target for notifications; starts the server if needed.
	bool Connect(const BMessenger& target);
	void Disconnect(const BMessenger& target);

	// Synchronous requests (the server answers from memory, at once).
	status_t Send(BMessage& request, BMessage* reply = NULL);
	bool FetchState(AppState& state);
	bool FetchHistory(std::vector<ps::ConnectionRecord>& history);

	status_t Resolve(int64 alert, bool allow, int32 scope, int32 lifetime);
	status_t SetRules(const std::vector<ps::Rule>& rules);
	status_t SetSettings(const ps::Settings& settings);
	status_t ChooseProfile(const std::optional<std::string>& profile);
	status_t Import(const std::string& content, int32* rules, int32* denied);
	status_t Export(std::string& content);
	status_t AddBlocklist(const std::string& url, const std::string& name);
	status_t RemoveBlocklist(const std::string& id);
	status_t EnableBlocklist(const std::string& id, bool enabled);
	status_t UpdateBlocklists();
	status_t ClearHistory();

	static bool ParseState(const char* json, AppState& state);

private:
	BMessenger fServer;
};
